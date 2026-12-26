// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! End-to-end `VeloVfs` CLI mounter and automated Windows kernel mount verification suite.
//!
//! Usage:
//!   cargo run -p velomount-core --example velo_mount -- --self-test
//!   cargo run -p velomount-core --example velo_mount -- <local_dir> [X:] [--staged]

#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use velomount_core::{
    winfsp_dl::{FileSystemHost, MountOptions},
    ChunkCacheConfig, InstrumentedBackend, LocalBackend, MetadataCacheConfig, StagingConfig,
    VeloVfs, VeloVfsConfig, WriteStrategy,
};

fn run_direct_mode_test(work_root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    println!("--- [Scenario A] DirectRandomWrite Mode (SFTP Model) ---");
    let remote_dir = work_root.join("remote_direct");
    fs::create_dir_all(remote_dir.join("Gallery"))?;

    // Seed 20 gallery files + 1 large 4 MiB streaming file on the "remote" directory
    for i in 0..20u32 {
        let content = format!("HEADER-{i:02}-THUMBNAIL-PAYLOAD").into_bytes();
        fs::write(
            remote_dir.join("Gallery").join(format!("Photo_{i:02}.bin")),
            content,
        )?;
    }
    let stream_len = 4 * 1024 * 1024; // 4 MiB (16 chunks of 256 KiB)
    let stream_bytes: Vec<u8> = (0..stream_len).map(|i| ((i * 13 + 5) % 253) as u8).collect();
    fs::write(remote_dir.join("LargeStream.bin"), &stream_bytes)?;

    let local = LocalBackend::new(&remote_dir, WriteStrategy::DirectRandomWrite)?;
    // Inject 12ms per remote read to simulate WAN RTT and measure concurrency / caching accurately
    let backend = Arc::new(InstrumentedBackend::new(
        local,
        Duration::from_millis(12),
        Duration::ZERO,
    ));

    let vfs_cfg = VeloVfsConfig {
        volume_label: String::from("VeloDirect"),
        read_only: false,
        max_concurrent_reads: 4, // Cap concurrent thumbnail reads at 4
        metadata_cache: MetadataCacheConfig {
            entry_ttl: Duration::from_secs(30),
            dir_ttl: Duration::from_secs(30),
            negative_ttl: Duration::from_secs(30),
            shell_negative_ttl: Duration::from_secs(120),
            max_entries: 16_384,
            ..MetadataCacheConfig::default()
        },
        chunk_cache: ChunkCacheConfig {
            chunk_size: 256 * 1024,          // 256 KiB blocks for fast E2E verification
            max_cache_bytes: 1024 * 1024,    // Strict 1 MiB ceiling (max 4 chunks for a 4 MiB file!)
            read_ahead_chunks: 2,
            prefetch_workers: 2,
            read_permit_timeout: Duration::from_secs(15),
            ..ChunkCacheConfig::default()
        },
        staging: StagingConfig::default(),
        ..VeloVfsConfig::default()
    };

    let vfs = VeloVfs::new(backend.clone(), vfs_cfg)?;
    let mut host = FileSystemHost::new(
        vfs,
        MountOptions::network("velomount", "direct")
            .with_file_system_name("VeloFS")
            .with_file_info_timeout_ms(0), // Force kernel to hit VeloVfs so our user-mode cache is tested directly!
    )?;
    let mp = host.mount(None)?;
    let mnt = PathBuf::from(format!("{mp}\\"));
    println!("  [A1] Mounted WinFsp.Net (\\\\velomount\\direct) at {}", mnt.display());

    // 1. Metadata & Negative Cache verification (`desktop.ini`, `Thumbs.db`, `autorun.inf`)
    let gallery_mnt = mnt.join("Gallery");
    let listed_count = fs::read_dir(&gallery_mnt)?.count();
    assert_eq!(listed_count, 20);

    let lists_after_warm = backend.list_calls.load(Ordering::SeqCst);
    let stats_after_warm = backend.stat_calls.load(Ordering::SeqCst);

    for _ in 0..40 {
        assert!(!gallery_mnt.join("desktop.ini").exists());
        assert!(!gallery_mnt.join("Thumbs.db").exists());
        assert!(!gallery_mnt.join("autorun.inf").exists());
        assert!(!gallery_mnt.join("Folder.jpg").exists());
        // Case-insensitive metadata lookup (`photo_05.BIN` -> `Photo_05.bin`)
        let md = fs::metadata(gallery_mnt.join("photo_05.BIN"))?;
        assert!(md.is_file());
    }
    assert_eq!(
        backend.list_calls.load(Ordering::SeqCst),
        lists_after_warm,
        "200 Explorer probes must cause 0 extra remote list_dir calls"
    );
    assert_eq!(
        backend.stat_calls.load(Ordering::SeqCst),
        stats_after_warm,
        "200 Explorer probes must cause 0 extra remote stat calls"
    );
    println!("  [A2] Verified 200 Explorer shell/metadata probes served with 0 remote RPCs");

    // 2. Thumbnail storm concurrency semaphore cap (20 threads reading 20 files concurrently)
    backend.reset_counters();
    let mut workers = Vec::new();
    for i in 0..20u32 {
        let p = gallery_mnt.join(format!("Photo_{i:02}.bin"));
        workers.push(std::thread::spawn(move || {
            let text = fs::read_to_string(&p).unwrap();
            assert!(text.starts_with(&format!("HEADER-{i:02}-")));
        }));
    }
    for w in workers {
        w.join().unwrap();
    }
    let peak = backend.peak_active_reads.load(Ordering::SeqCst);
    assert!(
        peak <= 4,
        "thumbnail storm exceeded semaphore cap: peak_active_reads={peak} > 4"
    );
    println!("  [A3] Verified 20-thread thumbnail storm capped at peak_active_reads={peak} (limit 4)");

    // 3. 4 MiB sequential stream through a 1 MiB (4-chunk) hard ceiling + Read-ahead prefetch
    let mut streamed = Vec::with_capacity(stream_len);
    {
        let mut f = File::open(mnt.join("LargeStream.bin"))?;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            streamed.extend_from_slice(&buf[..n]);
            let cached = host.fs().chunk_cache().current_cached_bytes();
            assert!(
                cached <= 1024 * 1024,
                "chunk cache exceeded 1 MiB ceiling: {cached}"
            );
        }
    }
    assert_eq!(streamed, stream_bytes);
    let (_hits, _misses, _coalesced, prefetched) = host.fs().chunk_cache().stats();
    println!(
        "  [A4] Verified 4 MiB stream with <= 1 MiB RAM ceiling (prefetched_chunks={prefetched})"
    );

    // 4. Direct random write, rename, and 2-phase delete
    let edit_file = mnt.join("DirectEdit.txt");
    {
        let mut f = File::create(&edit_file)?;
        f.write_all(b"Hello Direct VFS World!")?;
        f.seek(SeekFrom::Start(6))?;
        f.write_all(b"SFTP--")?;
    }
    assert_eq!(fs::read_to_string(&edit_file)?, "Hello SFTP-- VFS World!");
    let renamed_file = mnt.join("RenamedDirect.txt");
    fs::rename(&edit_file, &renamed_file)?;
    assert_eq!(
        fs::read_to_string(remote_dir.join("RenamedDirect.txt"))?,
        "Hello SFTP-- VFS World!"
    );
    fs::remove_file(&renamed_file)?;
    assert!(!remote_dir.join("RenamedDirect.txt").exists());
    println!("  [A5] Verified direct random write, rename, and 2-phase deletion");

    host.unmount();
    Ok(())
}

fn run_staged_mode_test(work_root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    println!("--- [Scenario B] StageAndUpload Mode (Cloud / WebDAV / OpenDAL Model) ---");
    let remote_dir = work_root.join("remote_cloud");
    let stage_dir = work_root.join("local_staging");
    fs::create_dir_all(&remote_dir)?;
    fs::write(remote_dir.join("ExistingCloud.txt"), b"0123456789ABCDEF")?;

    let local = LocalBackend::new(&remote_dir, WriteStrategy::StageAndUpload)?;
    // Simulate a 160ms slow cloud upload so we can test instant Read-After-Write while upload is in-flight!
    let backend = Arc::new(InstrumentedBackend::new(
        local,
        Duration::from_millis(5),
        Duration::from_millis(160),
    ));

    let vfs_cfg = VeloVfsConfig {
        volume_label: String::from("VeloCloud"),
        staging: StagingConfig {
            staging_dir: Some(stage_dir.clone()),
            upload_workers: 2,
            max_staging_bytes: 64 * 1024 * 1024,
            ..StagingConfig::default()
        },
        ..VeloVfsConfig::default()
    };

    let vfs = VeloVfs::new(backend.clone(), vfs_cfg)?;
    let mut host = FileSystemHost::new(
        vfs,
        MountOptions::network("velomount", "cloud")
            .with_file_system_name("VeloFS")
            .with_file_info_timeout_ms(0),
    )?;
    let mp = host.mount(None)?;
    let mnt = PathBuf::from(format!("{mp}\\"));
    println!("  [B1] Mounted WinFsp.Net (\\\\velomount\\cloud) at {}", mnt.display());

    // 1. Write new file -> CloseHandle triggers 160ms async upload -> Immediately read back in < 5ms!
    let doc_mnt = mnt.join("CloudReport.txt");
    fs::write(&doc_mnt, b"Draft V1 - Instant Local Staging")?;

    // Immediately re-open and verify linearizable Read-After-Write BEFORE the 160ms upload finishes!
    let immediate_meta = fs::metadata(&doc_mnt)?;
    assert_eq!(immediate_meta.len(), 32);
    let immediate_read = fs::read_to_string(&doc_mnt)?;
    assert_eq!(immediate_read, "Draft V1 - Instant Local Staging");

    // Re-edit while upload V1 is still in flight -> tests multi-generation requeue!
    fs::write(&doc_mnt, b"Final V2 - Concurrent Update Preserved!")?;
    assert_eq!(
        fs::read_to_string(&doc_mnt)?,
        "Final V2 - Concurrent Update Preserved!"
    );

    // Wait for background upload queue to drain
    assert!(
        host.fs().flush_pending_uploads(Duration::from_secs(5)),
        "background upload queue did not drain within 5s"
    );
    assert_eq!(
        fs::read_to_string(remote_dir.join("CloudReport.txt"))?,
        "Final V2 - Concurrent Update Preserved!"
    );
    println!("  [B2] Verified instant Read-After-Write & multi-generation background upload");

    // 2. Copy-on-Write hydration on random partial edit of an existing cloud file
    let existing_mnt = mnt.join("ExistingCloud.txt");
    {
        let mut f = OpenOptions::new().write(true).open(&existing_mnt)?;
        f.seek(SeekFrom::Start(4))?;
        f.write_all(b"PATCH")?;
    }
    assert_eq!(fs::read_to_string(&existing_mnt)?, "0123PATCH9ABCDEF");
    assert!(host.fs().flush_pending_uploads(Duration::from_secs(5)));
    assert_eq!(
        fs::read_to_string(remote_dir.join("ExistingCloud.txt"))?,
        "0123PATCH9ABCDEF"
    );

    // 3. Rename + 2-phase delete on staged backend
    let moved_mnt = mnt.join("MovedCloud.txt");
    fs::rename(&existing_mnt, &moved_mnt)?;
    assert!(remote_dir.join("MovedCloud.txt").exists());
    fs::remove_file(&moved_mnt)?;
    assert!(!remote_dir.join("MovedCloud.txt").exists());

    let (completed, failed) = host.fs().upload_stats();
    assert_eq!(failed, 0);
    assert!(completed >= 2);
    println!(
        "  [B3] Verified CoW hydration, rename, 2-phase delete (completed_uploads={completed}, failed=0)"
    );

    host.unmount();
    Ok(())
}

fn run_self_test() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== VeloMount Phase 2 (velomount-core) Live E2E Verification ===");
    let work_root = std::env::temp_dir().join(format!(
        "velomount_phase2_e2e_{}",
        velomount_core::winfsp_dl::now_filetime()
    ));
    let _ = fs::remove_dir_all(&work_root);
    fs::create_dir_all(&work_root)?;

    let res = (|| -> Result<(), Box<dyn std::error::Error>> {
        run_direct_mode_test(&work_root)?;
        run_staged_mode_test(&work_root)?;
        Ok(())
    })();

    let _ = fs::remove_dir_all(&work_root);
    res?;
    println!("=== ALL PHASE 2 VFS & CACHE E2E TESTS PASSED! ===");
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--self-test") {
        return run_self_test();
    }

    let staged = args.iter().any(|a| a == "--staged");
    let read_only = args.iter().any(|a| a == "--read-only");
    let positional: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with("--"))
        .collect();
    if positional.is_empty() {
        eprintln!("Usage: velo_mount <backing_folder> [drive_letter] [--staged] [--read-only]");
        std::process::exit(2);
    }

    let backing_dir = PathBuf::from(positional[0]);
    let mount_point = positional.get(1).copied();
    let strategy = if staged {
        WriteStrategy::StageAndUpload
    } else {
        WriteStrategy::DirectRandomWrite
    };

    let backend = Arc::new(LocalBackend::new(&backing_dir, strategy)?);
    let vfs = VeloVfs::new(
        backend,
        VeloVfsConfig {
            read_only,
            ..VeloVfsConfig::default()
        },
    )?;
    let mut host = FileSystemHost::new(
        vfs,
        MountOptions::network("velomount", "share")
            .with_file_system_name("VeloFS")
            .with_read_only(read_only),
    )?;
    let actual_mp = host.mount(mount_point)?;

    println!(
        "Mounted '{}' via VeloVfs ({strategy:?}) at {actual_mp}\\",
        backing_dir.display()
    );
    println!("Press ENTER to flush pending uploads and unmount...");
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);

    let _ = host.fs().flush_pending_uploads(Duration::from_secs(10));
    host.unmount();
    println!("Unmounted {actual_mp}\\ cleanly.");
    Ok(())
}
