// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Live E2E WinFsp Mount & LAN Benchmark Suite against a multi-protocol LAN test server.
//!
//! Exercises real Windows drive-letter mounts (`std::fs` CRUD, Korean UTF-8 filenames, random-offset
//! seeks, TLS TOFU/SHA-256 pinning, RFC 7616 Digest Auth, non-445 custom-port SMB2/3 + simultaneous
//! multi-account isolation, user-space NFSv3, FTP/FTPES/FTPS, and HTTP/HTTPS Autoindex Read-Only).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use velomount_core::{
    winfsp_dl::{FileSystemHost, MountOptions},
    ChunkCacheConfig, CloudBackend, CloudConfig, CloudProvider, FtpBackend, FtpConfig,
    FtpSecurityMode, HostKeyPolicy, HttpDirBackend, HttpDirConfig, MetadataCacheConfig, NfsBackend,
    NfsConfig, SecretString, SftpAuth, SftpBackend, SftpConfig, SmbBackend, SmbConfig,
    StagingConfig, StorageBackend, TlsCertPolicy, VeloVfs, VeloVfsConfig,
};

fn env_port(var_name: &str, default_port: u16) -> u16 {
    std::env::var(var_name)
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(default_port)
}

fn make_test_vfs_config(label: &str, read_only: bool) -> VeloVfsConfig {
    let label_owned = label.to_string();
    VeloVfsConfig {
        volume_label: label.to_string(),
        read_only,
        metadata_cache: MetadataCacheConfig {
            entry_ttl: Duration::from_secs(2),
            dir_ttl: Duration::from_secs(2),
            shell_negative_ttl: Duration::from_secs(2),
            ..MetadataCacheConfig::default()
        },
        chunk_cache: ChunkCacheConfig {
            chunk_size: 1024 * 1024, // 1 MiB chunk so 4~8 MiB tests exercise multi-chunk range & read-ahead!
            max_cache_bytes: 64 * 1024 * 1024,
            read_ahead_chunks: 2,
            prefetch_workers: 2,
            read_permit_timeout: Duration::from_secs(20),
            ..ChunkCacheConfig::default()
        },
        staging: StagingConfig {
            on_upload_error: Some(Arc::new(move |path, err| {
                eprintln!("[UPLOAD_ERROR][{label_owned}] {path}: {err}");
            })),
            ..StagingConfig::default()
        },
        ..VeloVfsConfig::default()
    }
}

fn run_mounted_rw_verification_and_bench<B: StorageBackend>(
    proto_name: &str,
    fs_name: &str,
    backend: Arc<B>,
    bench_mib: usize,
) -> Result<(f64, f64, f64), String> {
    let vfs = VeloVfs::new(backend, make_test_vfs_config(proto_name, false))
        .map_err(|e| format!("{proto_name}: VeloVfs::new failed: {e}"))?;
    let mut host = FileSystemHost::new(
        vfs,
        MountOptions::network("velomount", proto_name)
            .with_file_system_name(fs_name)
            .with_file_info_timeout_ms(0),
    )
    .map_err(|e| format!("{proto_name}: FileSystemHost::new failed: {e}"))?;

    let mp = host
        .mount(None)
        .map_err(|e| format!("{proto_name}: mount failed: {e}"))?;
    let root = format!("{mp}\\");

    let res = (|| -> Result<(f64, f64, f64), String> {
        let dir_kr = Path::new(&root).join(format!("한글테스트_{proto_name}"));
        let _ = fs::remove_dir_all(&dir_kr);
        fs::create_dir(&dir_kr)
            .map_err(|e| format!("{proto_name}: create_dir Korean failed: {e}"))?;

        let file_a = dir_kr.join("문서_초안.txt");
        let file_b = dir_kr.join("문서_최종.txt");
        let msg = format!("Hello {proto_name} from VeloMount Windows 11! 한글 UTF-8 무결성 확인");
        fs::write(&file_a, msg.as_bytes())
            .map_err(|e| format!("{proto_name}: write failed: {e}"))?;

        if !host.fs().flush_pending_uploads(Duration::from_secs(15)) {
            return Err(format!("{proto_name}: initial flush_pending_uploads timed out"));
        }
        if host.fs().upload_stats().1 > 0 {
            return Err(format!("{proto_name}: background upload error recorded"));
        }
        host.fs().clear_caches();

        let read_back = fs::read_to_string(&file_a)
            .map_err(|e| format!("{proto_name}: read_to_string after cache clear failed: {e}"))?;
        if read_back != msg {
            return Err(format!("{proto_name}: content mismatch: got {read_back:?}"));
        }

        fs::rename(&file_a, &file_b)
            .map_err(|e| format!("{proto_name}: rename failed: {e}"))?;
        host.fs().clear_caches();
        if !file_b.exists() {
            return Err(format!("{proto_name}: renamed file missing"));
        }

        // Folder rename verification (including nested file survival after cache clear)
        let sub_dir_a = dir_kr.join("하위폴더_원본");
        let sub_dir_b = dir_kr.join("하위폴더_변경됨");
        fs::create_dir(&sub_dir_a)
            .map_err(|e| format!("{proto_name}: create_dir subfolder failed: {e}"))?;
        let nested_orig = sub_dir_a.join("inside.txt");
        fs::write(&nested_orig, b"folder-rename-integrity")
            .map_err(|e| format!("{proto_name}: write nested file failed: {e}"))?;
        if !host.fs().flush_pending_uploads(Duration::from_secs(15)) {
            return Err(format!("{proto_name}: nested file flush timed out"));
        }
        if host.fs().upload_stats().1 > 0 {
            return Err(format!("{proto_name}: nested file upload error recorded"));
        }
        fs::rename(&sub_dir_a, &sub_dir_b)
            .map_err(|e| format!("{proto_name}: folder rename failed: {e}"))?;
        host.fs().clear_caches();
        let nested_moved = sub_dir_b.join("inside.txt");
        let nested_read = fs::read_to_string(&nested_moved)
            .map_err(|e| format!("{proto_name}: read nested file after folder rename failed: {e}"))?;
        if nested_read != "folder-rename-integrity" {
            return Err(format!(
                "{proto_name}: nested file content mismatch after folder rename: {nested_read:?}"
            ));
        }
        fs::remove_file(&nested_moved)
            .map_err(|e| format!("{proto_name}: remove nested file failed: {e}"))?;
        fs::remove_dir(&sub_dir_b)
            .map_err(|e| format!("{proto_name}: remove renamed folder failed: {e}"))?;

        // Benchmark sequential write (`bench_mib` MiB in 64 KiB Windows Explorer-sized blocks)
        let bench_path = dir_kr.join("bench_payload.bin");
        let total_bytes = bench_mib * 1024 * 1024;
        let mut block = vec![0u8; 64 * 1024];
        for (i, b) in block.iter_mut().enumerate() {
            *b = ((i * 31 + 17) & 0xFF) as u8;
        }

        let t_w = Instant::now();
        {
            let mut f = File::create(&bench_path)
                .map_err(|e| format!("{proto_name}: bench File::create failed: {e}"))?;
            let mut rem = total_bytes;
            while rem > 0 {
                let step = rem.min(block.len());
                f.write_all(&block[..step])
                    .map_err(|e| format!("{proto_name}: bench write_all failed: {e}"))?;
                rem -= step;
            }
            f.flush()
                .map_err(|e| format!("{proto_name}: bench flush failed: {e}"))?;
        }
        if !host.fs().flush_pending_uploads(Duration::from_secs(30)) {
            return Err(format!("{proto_name}: bench flush_pending_uploads timed out"));
        }
        if host.fs().upload_stats().1 > 0 {
            return Err(format!("{proto_name}: bench background upload error recorded"));
        }
        let write_secs = t_w.elapsed().as_secs_f64().max(1e-6);
        let write_mib_s = (bench_mib as f64) / write_secs;

        // Cold Random Seek latency at tail offset (`total_bytes - 65536`)
        host.fs().clear_caches();
        let tail_off = (total_bytes - 64 * 1024) as u64;
        let mut seek_buf = vec![0u8; 4096];
        let t_seek = Instant::now();
        {
            let mut f = File::open(&bench_path)
                .map_err(|e| format!("{proto_name}: seek File::open failed: {e}"))?;
            f.seek(SeekFrom::Start(tail_off))
                .map_err(|e| format!("{proto_name}: seek failed: {e}"))?;
            f.read_exact(&mut seek_buf)
                .map_err(|e| format!("{proto_name}: tail read_exact failed: {e}"))?;
        }
        let seek_ms = t_seek.elapsed().as_secs_f64() * 1000.0;
        if seek_buf[..] != block[..4096] {
            return Err(format!("{proto_name}: tail random seek byte verification failed!"));
        }

        // Cold Sequential Read (`bench_mib` MiB in 64 KiB reads)
        host.fs().clear_caches();
        let t_r = Instant::now();
        let mut read_total = 0usize;
        {
            let mut f = File::open(&bench_path)
                .map_err(|e| format!("{proto_name}: bench read File::open failed: {e}"))?;
            let mut rbuf = vec![0u8; 64 * 1024];
            loop {
                let n = f
                    .read(&mut rbuf)
                    .map_err(|e| format!("{proto_name}: bench read failed: {e}"))?;
                if n == 0 {
                    break;
                }
                read_total += n;
            }
        }
        let read_secs = t_r.elapsed().as_secs_f64().max(1e-6);
        if read_total != total_bytes {
            return Err(format!(
                "{proto_name}: sequential read length mismatch ({read_total} != {total_bytes})"
            ));
        }
        let read_mib_s = (bench_mib as f64) / read_secs;

        // Cleanup remote test files
        fs::remove_file(&bench_path)
            .map_err(|e| format!("{proto_name}: remove bench file failed: {e}"))?;
        fs::remove_file(&file_b)
            .map_err(|e| format!("{proto_name}: remove Korean file failed: {e}"))?;
        fs::remove_dir(&dir_kr)
            .map_err(|e| format!("{proto_name}: remove Korean dir failed: {e}"))?;

        Ok((write_mib_s, read_mib_s, seek_ms))
    })();

    let _ = host.fs().flush_pending_uploads(Duration::from_secs(10));
    host.unmount();
    res
}

fn run_webdav_folder_probe_single(
    label: &str,
    backend: Arc<CloudBackend>,
) -> (usize, usize) {
    let vfs = match VeloVfs::new(backend, make_test_vfs_config(label, false)) {
        Ok(v) => v,
        Err(e) => {
            println!("[FAIL] {label} | VeloVfs::new: {e}");
            return (0, 5);
        }
    };
    let mut host = match FileSystemHost::new(
        vfs,
        MountOptions::network("velomount", label)
            .with_file_system_name("VeloDAV")
            .with_file_info_timeout_ms(0),
    ) {
        Ok(h) => h,
        Err(e) => {
            println!("[FAIL] {label} | FileSystemHost::new: {e}");
            return (0, 5);
        }
    };
    let mp = match host.mount(None) {
        Ok(m) => m,
        Err(e) => {
            println!("[FAIL] {label} | mount: {e}");
            return (0, 5);
        }
    };
    let root_dir = Path::new(&format!("{mp}\\")).join(format!("ab_probe_{label}"));
    let _ = fs::remove_dir_all(&root_dir);
    if let Err(e) = fs::create_dir(&root_dir) {
        println!("[FAIL] {label} | create_dir probe root: {e}");
        host.unmount();
        return (0, 5);
    }

    let mut passed = 0usize;
    let total = 5usize;

    // 1. Control test: regular file rename
    let fa = root_dir.join("ctrl_a.txt");
    let fb = root_dir.join("ctrl_b.txt");
    let r1 = (|| -> Result<(), String> {
        fs::write(&fa, b"file-ctrl").map_err(|e| format!("write: {e}"))?;
        host.fs().flush_pending_uploads(Duration::from_secs(15));
        fs::rename(&fa, &fb).map_err(|e| format!("{e} (raw_os_error={:?})", e.raw_os_error()))?;
        host.fs().clear_caches();
        let got = fs::read_to_string(&fb).map_err(|e| format!("readback: {e}"))?;
        if got != "file-ctrl" {
            return Err(format!("mismatch: {got:?}"));
        }
        Ok(())
    })();
    match r1 {
        Ok(()) => {
            passed += 1;
            println!("  [PASS] {label:<14} | 1. file_rename");
        }
        Err(e) => println!("  [FAIL] {label:<14} | 1. file_rename -> {e}"),
    }

    // 2. ASCII folder rename with nested file
    let d_a = root_dir.join("DirOrig");
    let d_b = root_dir.join("DirRenamed");
    let r2 = (|| -> Result<(), String> {
        fs::create_dir(&d_a).map_err(|e| format!("create_dir: {e}"))?;
        fs::write(d_a.join("inside.txt"), b"ascii-ok").map_err(|e| format!("write: {e}"))?;
        host.fs().flush_pending_uploads(Duration::from_secs(15));
        fs::rename(&d_a, &d_b)
            .map_err(|e| format!("{e} (raw_os_error={:?})", e.raw_os_error()))?;
        host.fs().clear_caches();
        let got = fs::read_to_string(d_b.join("inside.txt")).map_err(|e| format!("readback: {e}"))?;
        if got != "ascii-ok" {
            return Err(format!("mismatch: {got:?}"));
        }
        Ok(())
    })();
    match r2 {
        Ok(()) => {
            passed += 1;
            println!("  [PASS] {label:<14} | 2. ascii_folder_rename");
        }
        Err(e) => println!("  [FAIL] {label:<14} | 2. ascii_folder_rename -> {e}"),
    }

    // 3. CJK + bracket folder rename with nested file
    let cjk_a = root_dir.join("中文 [폴더]");
    let cjk_b = root_dir.join("中文 [重命名]");
    let r3 = (|| -> Result<(), String> {
        fs::create_dir(&cjk_a).map_err(|e| format!("create_dir: {e}"))?;
        fs::write(cjk_a.join("memo.txt"), b"cjk-ok").map_err(|e| format!("write: {e}"))?;
        host.fs().flush_pending_uploads(Duration::from_secs(15));
        fs::rename(&cjk_a, &cjk_b)
            .map_err(|e| format!("{e} (raw_os_error={:?})", e.raw_os_error()))?;
        host.fs().clear_caches();
        let got = fs::read_to_string(cjk_b.join("memo.txt")).map_err(|e| format!("readback: {e}"))?;
        if got != "cjk-ok" {
            return Err(format!("mismatch: {got:?}"));
        }
        Ok(())
    })();
    match r3 {
        Ok(()) => {
            passed += 1;
            println!("  [PASS] {label:<14} | 3. cjk_bracket_folder_rename");
        }
        Err(e) => println!("  [FAIL] {label:<14} | 3. cjk_bracket_folder_rename -> {e}"),
    }

    // 4. Case-only folder rename
    let ci_a = root_dir.join("CaseDir");
    let ci_b = root_dir.join("casedir");
    let r4 = (|| -> Result<(), String> {
        fs::create_dir(&ci_a).map_err(|e| format!("create_dir: {e}"))?;
        fs::write(ci_a.join("f.txt"), b"case-ok").map_err(|e| format!("write: {e}"))?;
        host.fs().flush_pending_uploads(Duration::from_secs(15));
        fs::rename(&ci_a, &ci_b)
            .map_err(|e| format!("{e} (raw_os_error={:?})", e.raw_os_error()))?;
        host.fs().clear_caches();
        let got = fs::read_to_string(ci_b.join("f.txt")).map_err(|e| format!("readback: {e}"))?;
        if got != "case-ok" {
            return Err(format!("mismatch: {got:?}"));
        }
        Ok(())
    })();
    match r4 {
        Ok(()) => {
            passed += 1;
            println!("  [PASS] {label:<14} | 4. case_only_folder_rename");
        }
        Err(e) => println!("  [FAIL] {label:<14} | 4. case_only_folder_rename -> {e}"),
    }

    // 5. Cross-directory folder move (`SrcChild` -> `DestParent/MovedChild`)
    let parent = root_dir.join("DestParent");
    let src_ch = root_dir.join("SrcChild");
    let dst_ch = parent.join("MovedChild");
    let r5 = (|| -> Result<(), String> {
        fs::create_dir(&parent).map_err(|e| format!("create_dir parent: {e}"))?;
        fs::create_dir(&src_ch).map_err(|e| format!("create_dir src: {e}"))?;
        fs::write(src_ch.join("k.txt"), b"move-ok").map_err(|e| format!("write: {e}"))?;
        host.fs().flush_pending_uploads(Duration::from_secs(15));
        fs::rename(&src_ch, &dst_ch)
            .map_err(|e| format!("{e} (raw_os_error={:?})", e.raw_os_error()))?;
        host.fs().clear_caches();
        let got = fs::read_to_string(dst_ch.join("k.txt")).map_err(|e| format!("readback: {e}"))?;
        if got != "move-ok" {
            return Err(format!("mismatch: {got:?}"));
        }
        Ok(())
    })();
    match r5 {
        Ok(()) => {
            passed += 1;
            println!("  [PASS] {label:<14} | 5. cross_dir_folder_move");
        }
        Err(e) => println!("  [FAIL] {label:<14} | 5. cross_dir_folder_move -> {e}"),
    }

    // Cleanup regardless of pass/fail so repeated rounds stay clean
    let _ = fs::remove_dir_all(&root_dir);
    let _ = host.fs().flush_pending_uploads(Duration::from_secs(10));
    host.unmount();
    (passed, total)
}

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let webdav_folder_probe = raw_args.iter().any(|a| a == "--webdav-folder-probe");
    let include_sftp_s3 = raw_args.iter().any(|a| a == "--include-sftp-s3")
        || std::env::var("VELOMOUNT_LAB_INCLUDE_SFTP_S3")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
    let pos_args: Vec<&String> = raw_args
        .iter()
        .filter(|a| !a.starts_with("--"))
        .collect();

    let host_ip = pos_args
        .first()
        .map(|s| (*s).clone())
        .unwrap_or_else(|| String::from("127.0.0.1"));
    let bench_mib: usize = pos_args
        .get(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(8);

    let p_webdav_basic = env_port("VELOMOUNT_LAB_PORT_WEBDAV_BASIC", 8081);
    let p_webdav_digest = env_port("VELOMOUNT_LAB_PORT_WEBDAV_DIGEST", 8082);
    let p_webdavs = env_port("VELOMOUNT_LAB_PORT_WEBDAVS", 8443);
    let p_ftp = env_port("VELOMOUNT_LAB_PORT_FTP", 2121);
    let p_ftpes = env_port("VELOMOUNT_LAB_PORT_FTPES", 2122);
    let p_ftps = env_port("VELOMOUNT_LAB_PORT_FTPS", 2990);
    let p_rpcbind = env_port("VELOMOUNT_LAB_PORT_RPCBIND", 111);
    let p_nfs = env_port("VELOMOUNT_LAB_PORT_NFS", 2049);
    let p_nfs_mount = env_port("VELOMOUNT_LAB_PORT_NFS_MOUNT", 12049);
    let p_smb = env_port("VELOMOUNT_LAB_PORT_SMB", 4450);
    let p_sftp = env_port("VELOMOUNT_LAB_PORT_SFTP", 2222);
    let p_s3 = env_port("VELOMOUNT_LAB_PORT_S3", 9000);
    let total_tests = if include_sftp_s3 { 10 } else { 8 };

    let tofu_file = std::env::temp_dir().join(format!(
        "velomount_vaio_tls_tofu_{}.txt",
        std::process::id()
    ));
    let ssh_tofu_file = std::env::temp_dir().join(format!(
        "velomount_lab_ssh_tofu_{}.txt",
        std::process::id()
    ));
    let _ = fs::remove_file(&tofu_file);
    let _ = fs::remove_file(&ssh_tofu_file);
    let tofu_policy = TlsCertPolicy::TrustOnFirstUse {
        path: tofu_file.clone(),
    };

    if webdav_folder_probe {
        println!("=== VeloMount Live WebDAV Folder-Rename Probe ({host_ip}) ===");
        let mut total_pass = 0usize;
        let mut total_cases = 0usize;

        for (label, ep, policy) in [
            (
                "webdav_basic",
                format!("http://{host_ip}:{p_webdav_basic}"),
                TlsCertPolicy::SystemRoots,
            ),
            (
                "webdav_digest",
                format!("http://{host_ip}:{p_webdav_digest}"),
                TlsCertPolicy::SystemRoots,
            ),
            (
                "webdavs_tofu",
                format!("https://{host_ip}:{p_webdavs}"),
                tofu_policy.clone(),
            ),
        ] {
            let cfg = CloudConfig::new(CloudProvider::WebDav {
                endpoint: ep,
                username: Some(String::from("velouser")),
                password: Some(SecretString::new("velopass123!")),
                token: None,
                disable_depth_infinity: true,
            })
            .with_tls_policy(policy);
            match CloudBackend::connect(cfg) {
                Ok(b) => {
                    let (p, t) = run_webdav_folder_probe_single(label, Arc::new(b));
                    total_pass += p;
                    total_cases += t;
                }
                Err(e) => {
                    println!("  [FAIL] {label:<14} | connect failed: {e}");
                    total_cases += 5;
                }
            }
        }
        let _ = fs::remove_file(&tofu_file);
        let _ = fs::remove_file(&ssh_tofu_file);
        println!("PROBE_SUMMARY: {total_pass}/{total_cases} passed");
        if total_pass != total_cases {
            std::process::exit(1);
        }
        return;
    }

    println!("=== VeloMount Multi-Protocol Live E2E & LAN Benchmark Suite ({host_ip}, {bench_mib} MiB, {total_tests} protocols) ===");

    // 1. WebDAV Basic (:8081)
    {
        let cfg = CloudConfig::new(CloudProvider::WebDav {
            endpoint: format!("http://{host_ip}:{p_webdav_basic}"),
            username: Some(String::from("velouser")),
            password: Some(SecretString::new("velopass123!")),
            token: None,
            disable_depth_infinity: true,
        });
        let backend = Arc::new(CloudBackend::connect(cfg).expect("WebDAV Basic connect"));
        let (w, r, s) =
            run_mounted_rw_verification_and_bench("webdav_basic", "VeloDAV", backend, bench_mib)
                .expect("WebDAV Basic E2E");
        println!("[PASS] 1/{total_tests} WebDAV (Basic :{p_webdav_basic})            | Write: {w:6.2} MiB/s | Read: {r:6.2} MiB/s | TailSeek: {s:6.1} ms");
    }

    // 2. WebDAV RFC 7616 Digest Auth (:8082)
    {
        let cfg = CloudConfig::new(CloudProvider::WebDav {
            endpoint: format!("http://{host_ip}:{p_webdav_digest}"),
            username: Some(String::from("velouser")),
            password: Some(SecretString::new("velopass123!")),
            token: None,
            disable_depth_infinity: true,
        });
        let backend = Arc::new(CloudBackend::connect(cfg).expect("WebDAV Digest connect"));
        let (w, r, s) =
            run_mounted_rw_verification_and_bench("webdav_digest", "VeloDAV", backend, bench_mib)
                .expect("WebDAV Digest E2E");
        println!("[PASS] 2/{total_tests} WebDAV (RFC7616 Digest :{p_webdav_digest})   | Write: {w:6.2} MiB/s | Read: {r:6.2} MiB/s | TailSeek: {s:6.1} ms");
    }

    // 3. Self-Signed HTTPS WebDAVS + Digest + TOFU & MITM-Pin Guard (:8443)
    {
        // 3a. SystemRoots MUST reject self-signed LAN certificate!
        let strict_cfg = CloudConfig::new(CloudProvider::WebDav {
            endpoint: format!("https://{host_ip}:{p_webdavs}"),
            username: Some(String::from("velouser")),
            password: Some(SecretString::new("velopass123!")),
            token: None,
            disable_depth_infinity: true,
        })
        .with_tls_policy(TlsCertPolicy::SystemRoots);
        assert!(
            CloudBackend::connect(strict_cfg).is_err(),
            "SystemRoots must reject self-signed LAN TLS certificate!"
        );

        // 3b. Wrong SHA-256 Pin MUST reject potential MITM!
        let bad_pin_cfg = CloudConfig::new(CloudProvider::WebDav {
            endpoint: format!("https://{host_ip}:{p_webdavs}"),
            username: Some(String::from("velouser")),
            password: Some(SecretString::new("velopass123!")),
            token: None,
            disable_depth_infinity: true,
        })
        .with_tls_policy(TlsCertPolicy::PinSha256(String::from(
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )));
        assert!(
            CloudBackend::connect(bad_pin_cfg).is_err(),
            "Mismatched SHA256 pin must block connection!"
        );

        // 3c. TOFU records pin on first connect and mounts cleanly!
        let tofu_cfg = CloudConfig::new(CloudProvider::WebDav {
            endpoint: format!("https://{host_ip}:{p_webdavs}"),
            username: Some(String::from("velouser")),
            password: Some(SecretString::new("velopass123!")),
            token: None,
            disable_depth_infinity: true,
        })
        .with_tls_policy(tofu_policy.clone());
        let backend = Arc::new(CloudBackend::connect(tofu_cfg).expect("WebDAVS TOFU connect"));
        let fp = backend.peer_tls_sha256().expect("observed TLS SHA256 pin");
        let (w, r, s) =
            run_mounted_rw_verification_and_bench("webdavs_tofu", "VeloDAVS", backend, bench_mib)
                .expect("WebDAVS TOFU E2E");
        println!("[PASS] 3/{total_tests} WebDAVS (HTTPS TOFU+Digest)     | Write: {w:6.2} MiB/s | Read: {r:6.2} MiB/s | TailSeek: {s:6.1} ms | Pin: {fp}");
    }

    // 4. Plain FTP (:2121)
    {
        let cfg = FtpConfig::new(&host_ip, p_ftp, "velouser", "velopass123!")
            .with_security(FtpSecurityMode::Plain, TlsCertPolicy::SystemRoots);
        let backend = Arc::new(FtpBackend::connect(cfg).expect("Plain FTP connect"));
        let (w, r, s) =
            run_mounted_rw_verification_and_bench("ftp_plain", "VeloFTP", backend, bench_mib)
                .expect("Plain FTP E2E");
        println!("[PASS] 4/{total_tests} FTP (Plain + REST Range :{p_ftp})  | Write: {w:6.2} MiB/s | Read: {r:6.2} MiB/s | TailSeek: {s:6.1} ms");
    }

    // 5. Explicit FTPS (`AUTH TLS` + `PROT P` :2122) & Implicit FTPS (:2990)
    {
        let cfg_exp = FtpConfig::new(&host_ip, p_ftpes, "velouser", "velopass123!")
            .with_security(FtpSecurityMode::ExplicitTls, tofu_policy.clone());
        let backend = Arc::new(FtpBackend::connect(cfg_exp).expect("Explicit FTPS connect"));
        let (w, r, s) =
            run_mounted_rw_verification_and_bench("ftpes_tls", "VeloFTPS", backend, bench_mib)
                .expect("Explicit FTPS E2E");

        // Quick handshake + list verification on Implicit FTPS (:2990) as well
        let cfg_imp = FtpConfig::new(&host_ip, p_ftps, "velouser", "velopass123!")
            .with_security(FtpSecurityMode::ImplicitTls, tofu_policy.clone());
        let imp_backend = FtpBackend::connect(cfg_imp).expect("Implicit FTPS connect");
        let _ = imp_backend.list_dir("/").expect("Implicit FTPS list_dir");
        drop(imp_backend);

        println!("[PASS] 5/{total_tests} FTPS (Explicit :{p_ftpes} & Imp :{p_ftps})| Write: {w:6.2} MiB/s | Read: {r:6.2} MiB/s | TailSeek: {s:6.1} ms");
    }

    // 6. User-Space NFS v3 (:2049 + Portmapper :111 -> MOUNTv3 :12049, DirectRandomWrite)
    {
        let mut cfg = NfsConfig::new(&host_ip, "/lab/nfs").with_uid_gid(1000, 1000);
        if p_rpcbind != 111 || p_nfs != 2049 {
            cfg = cfg.with_ports(p_nfs, Some(p_nfs_mount));
        }
        let backend = Arc::new(NfsBackend::connect(cfg).expect("NFSv3 connect"));
        let sp = backend.space_info().expect("NFSv3 FSSTAT");
        let (w, r, s) =
            run_mounted_rw_verification_and_bench("nfsv3", "VeloNFS", backend, bench_mib)
                .expect("NFSv3 E2E");
        println!(
            "[PASS] 6/{total_tests} NFSv3 (:{p_nfs} DirectRandomWrite) | Write: {w:6.2} MiB/s | Read: {r:6.2} MiB/s | TailSeek: {s:6.1} ms | tmpfs {:.0} MiB",
            sp.total_bytes as f64 / (1024.0 * 1024.0)
        );
    }

    // 7. Custom-Port SMB2/3 (:4450) + Simultaneous Multi-Account Mount (`velouser` + `velouser2`)!
    {
        let cfg1 = SmbConfig::new(&host_ip, p_smb, "veloshare", "velouser", "velopass123!");
        let cfg2 = SmbConfig::new(&host_ip, p_smb, "veloshare", "velouser2", "velopass456!");
        let b1 = Arc::new(SmbBackend::connect(cfg1).expect("SMB user1 connect"));
        let dialect = b1.negotiated_dialect();

        // Simultaneously mount a SECOND drive to the SAME `host_ip:p_smb` under `velouser2`
        // (proving user-space isolation bypasses Windows Error 1219!)
        let b2 = Arc::new(SmbBackend::connect(cfg2).expect("SMB user2 simultaneous connect"));
        let vfs2 = VeloVfs::new(b2, make_test_vfs_config("smb_user2", false)).unwrap();
        let mut host2 = FileSystemHost::new(
            vfs2,
            MountOptions::network("velomount", "smb_user2").with_file_system_name("VeloSMB"),
        )
        .unwrap();
        let mp2 = host2.mount(None).expect("second simultaneous SMB account mount");
        let probe_file = Path::new(&format!("{mp2}\\")).join("multi_account_ok.txt");
        fs::write(&probe_file, b"user2-concurrent-ok").expect("user2 write while user1 connected");
        assert_eq!(fs::read(&probe_file).unwrap(), b"user2-concurrent-ok");
        fs::remove_file(&probe_file).unwrap();

        let (w, r, s) =
            run_mounted_rw_verification_and_bench("smb_custom4450", "VeloSMB", b1, bench_mib)
                .expect("SMB E2E");
        host2.unmount();

        println!(
            "[PASS] 7/{total_tests} SMB (Port {p_smb}, Dialect 0x{dialect:04X}, 2-Account Simultaneous) | Write: {w:6.2} MiB/s | Read: {r:6.2} MiB/s | TailSeek: {s:6.1} ms"
        );
    }

    // 8. HTTP (:8088) & Self-Signed HTTPS (:8443/pub) Autoindex Read-Only Mount
    {
        let cfg = HttpDirConfig::new(format!("https://{host_ip}:{p_webdavs}/pub"))
            .with_tls_policy(tofu_policy.clone());
        let backend = Arc::new(HttpDirBackend::connect(cfg).expect("HTTPS Autoindex connect"));
        let vfs = VeloVfs::new(backend, make_test_vfs_config("http_autoindex", true)).unwrap();
        let mut host = FileSystemHost::new(
            vfs,
            MountOptions::network("velomount", "http_autoindex")
                .with_file_system_name("VeloHTTP")
                .with_read_only(true),
        )
        .unwrap();
        let mp = host.mount(None).expect("HTTPS Autoindex mount");
        let root = format!("{mp}\\");

        // Verify nested Korean directory & file + exact 6 MiB `firmware.bin` Range seek!
        let kr_note = fs::read_to_string(
            Path::new(&root)
                .join("releases")
                .join("한글폴더")
                .join("릴리스노트.txt"),
        )
        .expect("read nested Korean note from HTTPS Autoindex");
        assert!(kr_note.contains("VeloMount 한글 파일 테스트"));

        let fw_path = Path::new(&root).join("releases").join("firmware.bin");
        let fw_meta = fs::metadata(&fw_path).expect("stat firmware.bin");
        assert_eq!(fw_meta.len(), 6 * 1024 * 1024);

        let t_seek = Instant::now();
        let mut f = File::open(&fw_path).unwrap();
        f.seek(SeekFrom::Start(5 * 1024 * 1024 + 12345)).unwrap();
        let mut slice = [0u8; 4096];
        f.read_exact(&mut slice).expect("HTTP Range partial read at 5 MiB offset");
        let seek_ms = t_seek.elapsed().as_secs_f64() * 1000.0;

        // Verify writes are strictly rejected on Read-Only HTTP Dir mount
        assert!(
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(Path::new(&root).join("blocked.txt"))
                .is_err(),
            "HTTP Autoindex mount must block write attempts!"
        );

        host.unmount();
        println!(
            "[PASS] 8/{total_tests} HTTPS Autoindex (:{p_webdavs}/pub Read-Only) | Nested Korean + 6 MiB Range Seek ({seek_ms:.1} ms) + Write-Block OK"
        );
    }

    if include_sftp_s3 {
        // 9. Hardened Dual-Plane SFTP (:2222, DirectRandomWrite)
        {
            let sftp_root = std::env::var("VELOMOUNT_LAB_SFTP_ROOT")
                .unwrap_or_else(|_| String::from("/sftp"));
            let cfg = SftpConfig::new(
                &host_ip,
                p_sftp,
                "velouser",
                SftpAuth::Password(SecretString::new("velopass123!")),
                HostKeyPolicy::TrustOnFirstUse {
                    path: ssh_tofu_file.clone(),
                },
            )
            .with_remote_root(sftp_root);
            let backend = Arc::new(SftpBackend::connect(cfg).expect("SFTP connect"));
            let cipher = backend
                .negotiated_cipher()
                .unwrap_or_else(|| String::from("ssh2"));
            let (w, r, s) =
                run_mounted_rw_verification_and_bench("sftp_dualplane", "VeloSFTP", backend, bench_mib)
                    .expect("SFTP Dual-Plane E2E");
            println!(
                "[PASS] 9/{total_tests} SFTP (Dual-Plane :{p_sftp}, {cipher}) | Write: {w:6.2} MiB/s | Read: {r:6.2} MiB/s | TailSeek: {s:6.1} ms"
            );
        }

        // 10. S3 Compatible Object Storage (:9000, VersityGW bucket `bench`)
        {
            let cfg = CloudConfig::new(CloudProvider::S3 {
                endpoint: Some(format!("http://{host_ip}:{p_s3}")),
                bucket: String::from("bench"),
                region: String::from("us-east-1"),
                access_key_id: Some(String::from("velouser")),
                secret_access_key: Some(SecretString::new("velopass123!")),
                virtual_host_style: false,
            });
            let backend = Arc::new(CloudBackend::connect(cfg).expect("S3 Compatible connect"));
            let (w, r, s) =
                run_mounted_rw_verification_and_bench("s3_bench", "VeloS3", backend, bench_mib)
                    .expect("S3 Compatible E2E");
            println!(
                "[PASS] 10/{total_tests} S3 Compatible (:{p_s3} bucket 'bench') | Write: {w:6.2} MiB/s | Read: {r:6.2} MiB/s | TailSeek: {s:6.1} ms"
            );
        }
    }

    let _ = fs::remove_file(&tofu_file);
    let _ = fs::remove_file(&ssh_tofu_file);
    println!("=== ALL {total_tests}/{total_tests} MULTI-PROTOCOL LIVE WINFSP MOUNT & BENCHMARK TESTS PASSED! ===");
}
