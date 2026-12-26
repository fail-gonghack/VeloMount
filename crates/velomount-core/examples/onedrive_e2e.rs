// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Safe, interactive live Microsoft OneDrive E2E verification harness.
//!
//! - Uses RFC 8252 Loopback + PKCE (`S256`) Public Client sign-in (no `client_secret`) so
//!   tokens stay strictly in process memory (`SecretString`) and are NEVER written to disk
//!   or printed to stdout.
//! - Verifies Public Client refresh-token exchange (exact Issue #1 regression path),
//!   read-only root `space_info()` & `list_dir("/")` (Personal Vault / OneNote / `remoteItem`
//!   resilience, printing counts only — never private filenames), and optional CRUD + > 4 MiB
//!   streaming upload-session overwrite + live WinFsp mount strictly inside a disposable
//!   isolated folder (`/_VeloMount_E2E_<ts>`) that is removed cleanly at the end.
//!
//! Usage:
//!   cargo run -p velomount-core --example onedrive_e2e -- --client-id <AZURE_CLIENT_ID>
//!   cargo run -p velomount-core --example onedrive_e2e -- --client-id <AZURE_CLIENT_ID> --read-only
//!   cargo run -p velomount-core --example onedrive_e2e -- --client-id <AZURE_CLIENT_ID> --mount-test

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use velomount_core::winfsp_dl::{now_filetime, FileSystemHost, MountOptions};
use velomount_core::{
    BackendError, ChunkCacheConfig, OAuthPkceRequest, OAuthProvider, OneDriveBackend,
    OneDriveConfig, StagingConfig, StorageBackend, VeloVfs, VeloVfsConfig,
    run_pkce_browser_login,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let get_arg = |flag: &str| -> Option<String> {
        args.windows(2)
            .find(|w| w[0] == flag)
            .map(|w| w[1].clone())
    };
    let has_flag = |flag: &str| args.iter().any(|a| a == flag);

    let Some(client_id) = get_arg("--client-id")
        .or_else(|| std::env::var("VELOMOUNT_ONEDRIVE_CLIENT_ID").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        eprintln!("Usage:");
        eprintln!("  onedrive_e2e --client-id <AZURE_PUBLIC_CLIENT_ID> [--read-only] [--mount-test]");
        eprintln!("  (or set VELOMOUNT_ONEDRIVE_CLIENT_ID environment variable)");
        return Err("missing --client-id".into());
    };

    let read_only_only = has_flag("--read-only");
    let run_mount_test = has_flag("--mount-test");

    println!("=== VeloMount Native OneDrive Live E2E Verification ===");
    println!("[1/6] Launching Public Client PKCE browser sign-in (redirect: 127.0.0.1:53682)...");

    let req = OAuthPkceRequest::new(OAuthProvider::OneDrive, client_id.clone(), None);
    let cancel = Arc::new(AtomicBool::new(false));
    let tokens = run_pkce_browser_login(req, cancel, |auth_url| {
        println!("      Opening browser for Microsoft sign-in...");
        let _ = Command::new("rundll32")
            .args(["url.dll,FileProtocolHandler", auth_url])
            .spawn();
    })?;

    let refresh_token = tokens.refresh_token.ok_or(
        "Microsoft did not return a refresh_token (check offline_access consent)",
    )?;
    println!("[1/6] PKCE sign-in succeeded (access_token + refresh_token held in memory only).");

    // Step 2: Explicitly test Public Client refresh_token-only connect (Issue #1 exact path!)
    println!("[2/6] Testing Public Client refresh-token-only connect (access_token=None, client_secret=None)...");
    let rotated_flag = Arc::new(AtomicBool::new(false));
    let latest_rt = Arc::new(Mutex::new(refresh_token.clone()));
    let rot_c = rotated_flag.clone();
    let rt_c = latest_rt.clone();
    let t0 = Instant::now();
    let root_cfg = OneDriveConfig::new(None, Some(refresh_token), Some(client_id.clone()), None)
        .with_root("/")
        .with_refresh_token_rotated_hook(Arc::new(move |new_rt| {
            rot_c.store(true, Ordering::SeqCst);
            *rt_c.lock().unwrap() = new_rt.clone();
        }));
    let root_backend = OneDriveBackend::connect(root_cfg)?;
    println!(
        "[2/6] Public Client refresh + connect PASSED in {} ms (refresh_token rotated: {})",
        t0.elapsed().as_millis(),
        rotated_flag.load(Ordering::SeqCst)
    );

    // Step 3: Read-only root quota & directory listing (privacy-safe: prints counts only!)
    let sp = root_backend.space_info()?;
    let total_gib = sp.total_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    let free_gib = sp.free_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    let root_entries = root_backend.list_dir("/")?;
    let dirs = root_entries.iter().filter(|e| e.metadata.is_dir()).count();
    let files = root_entries.len() - dirs;
    println!(
        "[3/6] Root inspection PASSED: quota {:.2} GiB free / {:.2} GiB total | root entries = {} ({} dirs, {} files)",
        free_gib, total_gib, root_entries.len(), dirs, files
    );

    if read_only_only {
        println!("=== READ-ONLY LIVE VERIFICATION PASSED ===");
        return Ok(());
    }

    // Step 4: Isolated disposable sandbox folder for write/upload/rename/delete verification
    let sandbox_name = format!("_VeloMount_E2E_{}", now_filetime());
    let sandbox_path = format!("/{sandbox_name}");
    println!("[4/6] Creating isolated sandbox folder '{sandbox_path}' under root...");
    root_backend.create_dir(&sandbox_path)?;

    let write_res: Result<(), Box<dyn std::error::Error>> = (|| {
        // 4a. Small file simple PUT with Korean & `#` special chars + Range read
        let small_path = format!("{sandbox_path}/테스트 #1.txt");
        let small_data = b"Hello VeloMount Native OneDrive Graph API (Korean & # test)!";
        let tmp_small = std::env::temp_dir().join(format!("vm_od_small_{}.txt", now_filetime()));
        fs::write(&tmp_small, small_data)?;
        let md_small = root_backend.put_staged_file(&small_path, &tmp_small, small_data.len() as u64)?;
        let _ = fs::remove_file(&tmp_small);
        assert_eq!(md_small.size, small_data.len() as u64);

        let mut slice = vec![0u8; 20];
        let n = root_backend.read_at(&small_path, 6, &mut slice)?;
        assert_eq!(&slice[..n], &small_data[6..6 + n]);
        println!("      Small file PUT + Range GET PASSED (Korean + `#` path verified).");

        // 4b. Large (> 4 MiB) resumable upload session (201 Created) + overwrite (200 OK) + CDN range seek
        let big_size = 5 * 1024 * 1024usize;
        let big_data: Vec<u8> = (0..big_size).map(|i| ((i * 31 + 11) % 251) as u8).collect();
        let tmp_big = std::env::temp_dir().join(format!("vm_od_big_{}.bin", now_filetime()));
        fs::write(&tmp_big, &big_data)?;
        let big_path = format!("{sandbox_path}/BigStream5M.bin");

        let last_sent = Arc::new(AtomicU64::new(0));
        let ls = last_sent.clone();
        let up_t0 = Instant::now();
        let md_big1 = root_backend.put_staged_file_with_progress(
            &big_path,
            &tmp_big,
            big_size as u64,
            None,
            None,
            &move |sent| {
                ls.store(sent, Ordering::SeqCst);
            },
        )?;
        assert_eq!(md_big1.size, big_size as u64);
        assert_eq!(last_sent.load(Ordering::SeqCst), big_size as u64);
        println!(
            "      5 MiB Upload Session (create 201) PASSED in {} ms.",
            up_t0.elapsed().as_millis()
        );

        let ov_t0 = Instant::now();
        let md_big2 = root_backend.put_staged_file(&big_path, &tmp_big, big_size as u64)?;
        let _ = fs::remove_file(&tmp_big);
        assert_eq!(md_big2.size, big_size as u64);
        println!(
            "      5 MiB Upload Session (overwrite 200 OK) PASSED in {} ms.",
            ov_t0.elapsed().as_millis()
        );

        let mut tail = vec![0u8; 16_384];
        let tail_off = (big_size - 16_384) as u64;
        let t_r1 = Instant::now();
        let n1 = root_backend.read_at(&big_path, tail_off, &mut tail)?;
        assert_eq!(n1, 16_384);
        assert_eq!(&tail[..], &big_data[big_size - 16_384..]);
        let r1_ms = t_r1.elapsed().as_millis();

        let mut mid = vec![0u8; 16_384];
        let t_r2 = Instant::now();
        let n2 = root_backend.read_at(&big_path, 1_000_000, &mut mid)?;
        assert_eq!(n2, 16_384);
        assert_eq!(&mid[..], &big_data[1_000_000..1_000_000 + 16_384]);
        let r2_ms = t_r2.elapsed().as_millis();
        println!(
            "      CDN Range seeks PASSED (cold 302+GET: {} ms, cached 1-RTT CDN: {} ms).",
            r1_ms, r2_ms
        );

        // 4c. Nested folder, cross-folder move, non-empty remove_dir protection
        let sub_dir = format!("{sandbox_path}/SubDir");
        let moved_path = format!("{sub_dir}/MovedSmall.txt");
        root_backend.create_dir(&sub_dir)?;
        root_backend.rename(&small_path, &moved_path, false)?;
        assert_eq!(root_backend.stat(&small_path), Err(BackendError::NotFound));
        assert_eq!(root_backend.remove_dir(&sub_dir), Err(BackendError::DirectoryNotEmpty));
        root_backend.remove_file(&moved_path)?;
        root_backend.remove_dir(&sub_dir)?;
        root_backend.remove_file(&big_path)?;
        println!("[5/6] CRUD, cross-folder move, non-empty dir guard, and file cleanup PASSED.");

        // Optional Step 5b: Live WinFsp mount strictly jailed to `sandbox_path`
        if run_mount_test {
            println!("[5b/6] Running live WinFsp mount test jailed to '{sandbox_path}'...");
            let current_rt = latest_rt.lock().unwrap().clone();
            let jailed_cfg = OneDriveConfig::new(
                Some(tokens.access_token.clone()),
                Some(current_rt),
                Some(client_id.clone()),
                None,
            )
            .with_root(&sandbox_path);
            let jailed = Arc::new(OneDriveBackend::connect(jailed_cfg)?);
            let vfs = VeloVfs::new(
                jailed,
                VeloVfsConfig {
                    volume_label: String::from("VeloOneDriveE2E"),
                    chunk_cache: ChunkCacheConfig {
                        chunk_size: 256 * 1024,
                        max_cache_bytes: 2 * 1024 * 1024,
                        read_ahead_chunks: 1,
                        ..ChunkCacheConfig::default()
                    },
                    staging: StagingConfig::default(),
                    ..VeloVfsConfig::default()
                },
            )?;
            let mut host = FileSystemHost::new(
                vfs,
                MountOptions::network("velomount", "onedrive_e2e")
                    .with_file_system_name("VeloOneDrive")
                    .with_file_info_timeout_ms(0),
            )?;
            let mp = host.mount(None)?;
            let root_win = PathBuf::from(format!("{mp}\\"));

            fs::write(root_win.join("WinFspNote.txt"), b"Live WinFsp OneDrive E2E!")?;
            assert!(host.fs().flush_pending_uploads(Duration::from_secs(30)));
            {
                let mut f = fs::File::open(root_win.join("WinFspNote.txt"))?;
                f.seek(SeekFrom::Start(5))?;
                let mut part = [0u8; 6];
                f.read_exact(&mut part)?;
                assert_eq!(&part, b"WinFsp");
            }
            fs::rename(
                root_win.join("WinFspNote.txt"),
                root_win.join("WinFspRenamed.txt"),
            )?;
            fs::remove_file(root_win.join("WinFspRenamed.txt"))?;
            host.unmount();
            println!("[5b/6] Live WinFsp mount at {mp}\\ PASSED and unmounted cleanly.");
        }
        Ok(())
    })();

    // Always clean up the temporary sandbox folder even if a check failed
    println!("[6/6] Cleaning up isolated sandbox folder '{sandbox_path}'...");
    if let Ok(rem) = root_backend.list_dir(&sandbox_path) {
        for e in rem {
            let p = format!("{sandbox_path}/{}", e.name);
            if e.metadata.is_dir() {
                let _ = root_backend.remove_dir(&p);
            } else {
                let _ = root_backend.remove_file(&p);
            }
        }
    }
    let _ = root_backend.remove_dir(&sandbox_path);

    write_res?;
    println!("=== ALL LIVE MICROSOFT ONEDRIVE E2E CHECKS PASSED! ===");
    Ok(())
}
