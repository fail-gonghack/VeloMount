// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Live Multi-User WinFsp E2E Verification Suite for:
//! 1. Stale `ChunkCache` auto-invalidation on out-of-band remote edits (P0-1)
//! 2. WebDAV `If-Match` (HTTP 412) conflict detection & conflict backup preservation (P0-2)
//! 3. RFC 4918 WebDAV Class 2 `LOCK`/`UNLOCK` with same WebDAV account across 2 simultaneous
//!    Windows mounts (Basic `:8081` & RFC 7616 Digest `:8082`) -> dynamic `FILE_ATTRIBUTE_READONLY`,
//!    `ERROR_SHARING_VIOLATION`, owner notification, and Office atomic-save `MOVE` with token (P1)
//! 4. Class-1 WebDAV (`:8083`, `DAV: 1` / `405` on `LOCK`) automatic `.velolock.*` hidden lockfile
//!    fallback + Explorer listing hiding + `force_unlock` recovery (P2)
//! 5. MS Office `~$*` companion lockfile immediate upload while handle stays open

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use velomount_core::{
    winfsp_dl::{FileSystemHost, MountOptions},
    ChunkCacheConfig, CloudBackend, CloudConfig, CloudProvider, FileLockConfig, FileLockMode,
    LockMechanism, MetadataCacheConfig, SecretString, StagingConfig, StorageBackend, VeloVfs,
    VeloVfsConfig,
};

fn connect_webdav(endpoint: &str) -> Arc<CloudBackend> {
    let cfg = CloudConfig::new(CloudProvider::WebDav {
        endpoint: endpoint.to_string(),
        username: Some(String::from("velouser")),
        password: Some(SecretString::new("velopass123!")),
        token: None,
        disable_depth_infinity: true,
    });
    Arc::new(CloudBackend::connect(cfg).unwrap_or_else(|e| panic!("WebDAV connect {endpoint} failed: {e}")))
}

type LockNoticeLog = Arc<Mutex<Vec<(String, String)>>>;
type ConflictNoticeLog = Arc<Mutex<Vec<(String, String, String)>>>;

#[allow(clippy::too_many_arguments)]
fn mount_user_vfs<B: StorageBackend>(
    backend: Arc<B>,
    share_name: &str,
    owner: &str,
    client_id: &str,
    lock_mode: FileLockMode,
    ttl_ms: u64,
    lock_notices: Option<LockNoticeLog>,
    conflict_notices: Option<ConflictNoticeLog>,
) -> (FileSystemHost<VeloVfs<B>>, String) {
    let vfs_cfg = VeloVfsConfig {
        volume_label: share_name.to_string(),
        metadata_cache: MetadataCacheConfig {
            entry_ttl: Duration::from_millis(ttl_ms),
            dir_ttl: Duration::from_millis(ttl_ms),
            negative_ttl: Duration::from_millis(ttl_ms),
            ..MetadataCacheConfig::default()
        },
        chunk_cache: ChunkCacheConfig {
            chunk_size: 256 * 1024,
            max_cache_bytes: 16 * 1024 * 1024,
            ..ChunkCacheConfig::default()
        },
        staging: StagingConfig {
            conflict_protection: true,
            conflict_host_tag: owner.split('@').nth(1).unwrap_or("PC").to_string(),
            on_upload_conflict: conflict_notices.map(|buf| {
                Arc::new(move |orig: &str, bak: &str, reason: &str| {
                    buf.lock().unwrap().push((
                        orig.to_string(),
                        bak.to_string(),
                        reason.to_string(),
                    ));
                }) as velomount_core::UploadConflictHook
            }),
            ..StagingConfig::default()
        },
        file_lock: FileLockConfig {
            mode: lock_mode,
            owner_label: owner.to_string(),
            client_id: client_id.to_string(),
            lease_ttl_secs: 60,
            dir_scan_ttl: Duration::from_millis(300),
            notice_cooldown: Duration::from_millis(200),
            on_locked_by_other: lock_notices.map(|buf| {
                Arc::new(move |path: &str, who: &str| {
                    buf.lock().unwrap().push((path.to_string(), who.to_string()));
                }) as velomount_core::FileLockNoticeHook
            }),
        },
        ..VeloVfsConfig::default()
    };

    let vfs = VeloVfs::new(backend, vfs_cfg).expect("VeloVfs::new");
    let mut host = FileSystemHost::new(
        vfs,
        MountOptions::network("velomount", share_name)
            .with_file_system_name("VeloDAV")
            .with_file_info_timeout_ms(0),
    )
    .expect("FileSystemHost::new");
    let mp = host.mount(None).expect("host.mount");
    (host, format!("{mp}\\"))
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let start = std::time::Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    pred()
}

fn test_class2_webdav_locks(label: &str, endpoint: &str) {
    println!("\n--- [{label}] Testing RFC 4918 WebDAV Class 2 on {endpoint} ---");
    let backend_a = connect_webdav(endpoint);
    let backend_b = connect_webdav(endpoint);
    assert!(
        backend_a.supports_native_lock(),
        "{label}: expected server to advertise WebDAV Class 2 LOCK"
    );
    assert!(backend_b.supports_native_lock());

    let bob_lock_notices = Arc::new(Mutex::new(Vec::new()));
    let (mut host_a, root_a) = mount_user_vfs(
        backend_a,
        &format!("davA_{label}"),
        "Alice@OFFICE-1",
        "alice-client-01",
        FileLockMode::Auto,
        500,
        None,
        None,
    );
    let (mut host_b, root_b) = mount_user_vfs(
        backend_b,
        &format!("davB_{label}"),
        "Bob@OFFICE-2",
        "bob-client-02",
        FileLockMode::Auto,
        500,
        Some(bob_lock_notices.clone()),
        None,
    );

    assert_eq!(
        host_a.fs().file_lock().active_mechanism(),
        Some(LockMechanism::WebDavNative)
    );

    let dir_name = format!("팀공유_{label}");
    let dir_a = Path::new(&root_a).join(&dir_name);
    let dir_b = Path::new(&root_b).join(&dir_name);
    let _ = fs::remove_dir_all(&dir_a);
    fs::create_dir(&dir_a).expect("create shared dir");

    let file_a = dir_a.join("견적서_2026.xlsx");
    let file_b = dir_b.join("견적서_2026.xlsx");

    // Seed initial document via Alice and flush to WebDAV server
    fs::write(&file_a, b"initial-budget-v1").expect("seed budget");
    assert!(host_a.fs().flush_pending_uploads(Duration::from_secs(10)));
    host_b.fs().clear_caches();

    // 1. Stale ChunkCache Auto-Invalidation check: Bob reads v1, Alice updates to v2, Bob re-reads v2 without manual cache clear!
    assert_eq!(fs::read_to_string(&file_b).unwrap(), "initial-budget-v1");
    std::thread::sleep(Duration::from_millis(1100)); // ensure distinct 1s Apache mtime/ETag
    fs::write(&file_a, b"updated-budget-v2-by-alice").expect("alice writes v2");
    assert!(host_a.fs().flush_pending_uploads(Duration::from_secs(10)));
    assert!(
        wait_until(Duration::from_secs(3), || {
            fs::read_to_string(&file_b).is_ok_and(|s| s == "updated-budget-v2-by-alice")
        }),
        "{label}: Bob must automatically observe v2 via stale ChunkCache auto-invalidation!"
    );
    println!("  [PASS] Stale ChunkCache auto-invalidation verified (v1 -> v2 without manual refresh)");

    // 2. Same WebDAV account (`velouser`) concurrent open: Alice opens R/W -> Bob blocked & gets READONLY + owner notice!
    let mut alice_handle = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&file_a)
        .expect("Alice R/W open must acquire RFC 4918 LOCK");
    assert!(!fs::metadata(&file_a).unwrap().permissions().readonly());

    // Bob's R/W open MUST fail with sharing violation / access error and notify Alice@OFFICE-1!
    let bob_rw_res = OpenOptions::new().read(true).write(true).open(&file_b);
    assert!(
        bob_rw_res.is_err(),
        "{label}: Bob's R/W open must be rejected while Alice holds WebDAV LOCK"
    );
    let notices_snap = bob_lock_notices.lock().unwrap().clone();
    assert!(
        notices_snap
            .iter()
            .any(|(p, who)| p.contains("견적서_2026.xlsx") && who == "Alice@OFFICE-1"),
        "{label}: Bob must be notified that Alice@OFFICE-1 holds the lock, got {notices_snap:?}"
    );

    // Bob's read-only open succeeds and dynamically reports FILE_ATTRIBUTE_READONLY!
    let bob_md = fs::metadata(&file_b).expect("Bob metadata");
    assert!(
        bob_md.permissions().readonly(),
        "{label}: Bob must observe FILE_ATTRIBUTE_READONLY on Alice's locked file"
    );
    let mut bob_buf = String::new();
    File::open(&file_b)
        .expect("Bob read-only open must succeed")
        .read_to_string(&mut bob_buf)
        .unwrap();
    assert_eq!(bob_buf, "updated-budget-v2-by-alice");

    // Bob cannot delete Alice's locked file
    assert!(
        fs::remove_file(&file_b).is_err(),
        "{label}: Bob must not be able to delete Alice's locked file"
    );

    // 3. Alice writes & closes -> background PUT uses Alice's Lock-Token -> auto UNLOCK -> Bob can now edit!
    alice_handle.set_len(0).unwrap();
    alice_handle.write_all(b"alice-locked-save-v3").unwrap();
    drop(alice_handle);
    assert!(host_a.fs().flush_pending_uploads(Duration::from_secs(10)));
    assert!(
        wait_until(Duration::from_secs(5), || {
            host_a.fs().active_locks_snapshot().is_empty()
        }),
        "{label}: Alice's lock must unlock automatically once background upload completes"
    );

    // Now Bob acquires write access and sees v3!
    let mut bob_handle = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&file_b)
        .expect("Bob R/W open must succeed after Alice unlocks");
    let mut bob_v3 = String::new();
    bob_handle.read_to_string(&mut bob_v3).unwrap();
    assert_eq!(bob_v3, "alice-locked-save-v3");
    drop(bob_handle);
    assert!(
        wait_until(Duration::from_secs(3), || {
            host_b.fs().active_locks_snapshot().is_empty()
        })
    );
    println!("  [PASS] RFC 4918 WebDAV LOCK/UNLOCK + dynamic READONLY + owner notice verified (same account)");

    // 4. Office-style atomic save (`ReplaceFileW` sequence: rename locked original -> backup using
    //    `src_token`, move temp -> original, close & remove backup) + direct `dst_token` MOVE verify!
    let alice_hold = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0x1 | 0x2 | 0x4)
        .open(&file_a)
        .expect("Alice re-locks target");
    let tmp_office = dir_a.join("~WRL0001.tmp");
    let bak_office = dir_a.join("~WRL0002.tmp");
    fs::write(&tmp_office, b"office-atomic-save-v4").expect("write temp file");
    assert!(host_a.fs().flush_pending_uploads(Duration::from_secs(10)));

    // 4a. Direct WebDAV `MOVE` over locked `dst` with owned `dst_token` MUST succeed on server,
    //     while peer's token-less `MOVE` MUST fail with `Locked`!
    let rel_target = format!("/{dir_name}/견적서_2026.xlsx");
    let rel_tmp = format!("/{dir_name}/~WRL0001.tmp");
    let rel_peer_tmp = format!("/{dir_name}/~PEER.tmp");
    let peer_tmp = dir_b.join("~PEER.tmp");
    fs::write(&peer_tmp, b"peer-hijack-attempt").unwrap();
    assert!(host_b.fs().flush_pending_uploads(Duration::from_secs(10)));
    assert!(
        host_b
            .fs()
            .backend()
            .rename_with_lock(&rel_peer_tmp, &rel_target, true, None, None)
            .is_err(),
        "{label}: peer MOVE without Lock-Token over Alice's locked file MUST be rejected"
    );
    let _ = fs::remove_file(&peer_tmp);

    let alice_tok = host_a
        .fs()
        .file_lock()
        .owned_token_for(&rel_target)
        .expect("Alice must own RFC 4918 Lock-Token");
    host_a
        .fs()
        .backend()
        .rename_with_lock(&rel_tmp, &rel_target, true, None, Some(&alice_tok))
        .expect("owner MOVE with `If: <dst> (<token>)` over own locked target must succeed");

    // 4b. Mounted VFS `ReplaceFileW` swap: rename locked `file_a` -> `bak_office` (uses `src_token`),
    //     then rename fresh temp -> `file_a`, close handle, remove backup.
    let tmp_office2 = dir_a.join("~WRL0003.tmp");
    fs::write(&tmp_office2, b"office-replacefile-v5").unwrap();
    assert!(host_a.fs().flush_pending_uploads(Duration::from_secs(10)));
    fs::rename(&file_a, &bak_office).expect("renaming own locked file to backup must succeed");
    fs::rename(&tmp_office2, &file_a).expect("moving temp into original path must succeed");
    drop(alice_hold);
    assert!(host_a.fs().flush_pending_uploads(Duration::from_secs(10)));
    let _ = fs::remove_file(&bak_office);
    host_b.fs().clear_caches();
    assert_eq!(fs::read_to_string(&file_b).unwrap(), "office-replacefile-v5");
    println!("  [PASS] Office atomic-save MOVE (`If: <dst> (<token>)` & `ReplaceFileW` swap) verified");

    // 5. App companion lockfile (`~$*`) immediate upload while writer handle stays open
    let office_lock_a = dir_a.join("~$견적서_2026.xlsx");
    let office_lock_b = dir_b.join("~$견적서_2026.xlsx");
    let mut held_owner_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&office_lock_a)
        .expect("create ~$ owner file");
    held_owner_file.write_all(b"Alice-Office-Owner").unwrap();
    held_owner_file.flush().unwrap();
    // Do NOT close `held_owner_file` yet — Bob must still see it immediately!
    assert!(
        wait_until(Duration::from_secs(5), || {
            fs::read_to_string(&office_lock_b).is_ok_and(|s| s == "Alice-Office-Owner")
        }),
        "{label}: Bob must see ~$ companion lock file while Alice keeps its handle open!"
    );
    drop(held_owner_file);
    let _ = fs::remove_file(&office_lock_a);
    println!("  [PASS] MS Office `~$*` immediate upload while handle stays open verified");

    // Cleanup
    let _ = fs::remove_file(&file_a);
    let _ = fs::remove_dir(&dir_a);
    host_a.unmount();
    host_b.unmount();
}

fn test_if_match_conflict_backup(endpoint: &str) {
    println!("\n--- [Conflict Backup] Testing WebDAV If-Match (HTTP 412) on {endpoint} ---");
    let backend_a = connect_webdav(endpoint);
    let backend_b = connect_webdav(endpoint);
    let bob_conflicts = Arc::new(Mutex::new(Vec::new()));

    let (mut host_a, root_a) = mount_user_vfs(
        backend_a,
        "davConfA",
        "Alice@PC-ALICE",
        "conf-a",
        FileLockMode::Off,
        10_000,
        None,
        None,
    );
    let (mut host_b, root_b) = mount_user_vfs(
        backend_b,
        "davConfB",
        "Bob@PC-BOB",
        "conf-b",
        FileLockMode::Off,
        10_000,
        None,
        Some(bob_conflicts.clone()),
    );

    let dir_a = Path::new(&root_a).join("충돌테스트");
    let dir_b = Path::new(&root_b).join("충돌테스트");
    let _ = fs::remove_dir_all(&dir_a);
    fs::create_dir(&dir_a).unwrap();

    let file_a = dir_a.join("계약서.txt");
    let file_b = dir_b.join("계약서.txt");
    fs::write(&file_a, b"v1-original").unwrap();
    assert!(host_a.fs().flush_pending_uploads(Duration::from_secs(10)));

    // Bob opens v1 and starts editing (captures v1 ETag!)
    let mut bob_f = OpenOptions::new().read(true).write(true).open(&file_b).unwrap();
    let mut tmp = String::new();
    bob_f.read_to_string(&mut tmp).unwrap();
    assert_eq!(tmp, "v1-original");
    bob_f.set_len(0).unwrap();
    bob_f.seek(SeekFrom::Start(0)).unwrap();
    bob_f.write_all(b"bob-conflicting-edit").unwrap();

    // Before Bob closes, Alice modifies & uploads v2 (changing Apache's ETag!)
    std::thread::sleep(Duration::from_millis(1100));
    fs::write(&file_a, b"alice-authoritative-v2").unwrap();
    assert!(host_a.fs().flush_pending_uploads(Duration::from_secs(10)));

    // Now Bob closes -> background PUT sends `If-Match: <v1-etag>` -> HTTP 412 -> conflict backup saved!
    drop(bob_f);
    assert!(host_b.fs().flush_pending_uploads(Duration::from_secs(10)));

    host_a.fs().clear_caches();
    assert_eq!(
        fs::read_to_string(&file_a).unwrap(),
        "alice-authoritative-v2",
        "Alice's newer version MUST NOT be overwritten!"
    );
    assert_eq!(host_b.fs().conflict_backup_count(), 1);
    let events = bob_conflicts.lock().unwrap().clone();
    assert_eq!(events.len(), 1, "expected 1 conflict backup hook event");
    let backup_leaf = events[0].1.rsplit('/').next().unwrap();
    assert!(backup_leaf.contains("conflict - PC-BOB"));
    assert_eq!(
        fs::read_to_string(dir_a.join(backup_leaf)).unwrap(),
        "bob-conflicting-edit"
    );
    println!("  [PASS] HTTP 412 If-Match prevented silent overwrite; saved '{backup_leaf}'");

    let _ = fs::remove_file(dir_a.join(backup_leaf));
    let _ = fs::remove_file(&file_a);
    let _ = fs::remove_dir(&dir_a);
    host_a.unmount();
    host_b.unmount();
}

fn test_class1_lockfile_fallback(endpoint: &str) {
    println!("\n--- [Class-1 Fallback] Testing Auto `.velolock.*` Fallback on {endpoint} ---");
    let backend_a = connect_webdav(endpoint);
    let backend_b = connect_webdav(endpoint);
    assert!(
        !backend_a.supports_native_lock(),
        "Class-1 WebDAV (:8083) must NOT advertise native Class-2 LOCK"
    );

    let bob_notices = Arc::new(Mutex::new(Vec::new()));
    let (mut host_a, root_a) = mount_user_vfs(
        backend_a,
        "davC1A",
        "Alice@DESIGN-1",
        "c1-alice",
        FileLockMode::Auto,
        400,
        None,
        None,
    );
    let (mut host_b, root_b) = mount_user_vfs(
        backend_b,
        "davC1B",
        "Bob@DESIGN-2",
        "c1-bob",
        FileLockMode::Auto,
        400,
        Some(bob_notices.clone()),
        None,
    );

    assert_eq!(
        host_a.fs().file_lock().active_mechanism(),
        Some(LockMechanism::CooperativeLockfile)
    );

    let dir_a = Path::new(&root_a).join("설계폴더");
    let dir_b = Path::new(&root_b).join("설계폴더");
    let _ = fs::remove_dir_all(&dir_a);
    fs::create_dir(&dir_a).unwrap();

    let file_a = dir_a.join("도면.dwg");
    let file_b = dir_b.join("도면.dwg");
    fs::write(&file_a, b"cad-drawing-v1").unwrap();
    assert!(host_a.fs().flush_pending_uploads(Duration::from_secs(10)));

    // Alice opens for editing -> creates hidden `.velolock.도면.dwg`
    let alice_f = OpenOptions::new().read(true).write(true).open(&file_a).unwrap();

    // Directory listing on Bob MUST hide `.velolock.도면.dwg` while marking `도면.dwg` READONLY!
    host_b.fs().clear_caches();
    let entries: Vec<String> = fs::read_dir(&dir_b)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        entries,
        vec!["도면.dwg"],
        "hidden `.velolock.*` files must not clutter Explorer listings"
    );
    assert!(
        fs::metadata(&file_b).unwrap().permissions().readonly(),
        "Bob must see FILE_ATTRIBUTE_READONLY immediately after directory listing"
    );
    assert!(
        OpenOptions::new().read(true).write(true).open(&file_b).is_err(),
        "Bob's R/W open must be blocked under lockfile fallback"
    );
    // Just like MS Office / Hancom / AutoCAD, app falls back to Read-Only open -> triggers owner notice!
    let mut ro_content = String::new();
    File::open(&file_b)
        .expect("Bob read-only fallback open must succeed")
        .read_to_string(&mut ro_content)
        .unwrap();
    assert_eq!(ro_content, "cad-drawing-v1");
    assert!(bob_notices
        .lock()
        .unwrap()
        .iter()
        .any(|(_, who)| who == "Alice@DESIGN-1"));

    // Verify lock snapshot reports Alice@DESIGN-1
    let bob_snap = host_b.fs().active_locks_snapshot();
    assert_eq!(bob_snap.len(), 1);
    assert!(!bob_snap[0].is_mine);
    assert_eq!(bob_snap[0].owner, "Alice@DESIGN-1");

    // Release Alice's lock -> Bob acquires cleanly -> then verify `force_unlock` clears an active lock!
    drop(alice_f);
    assert!(wait_until(Duration::from_secs(4), || {
        host_a.fs().active_locks_snapshot().is_empty()
    }));

    host_b.fs().clear_caches();
    assert!(!fs::metadata(&file_b).unwrap().permissions().readonly());
    let bob_hold = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&file_b)
        .expect("Bob R/W open must succeed after Alice releases lockfile");
    // Simulate admin clicking "Force unlock" in Tray menu on Alice's side to clear Bob's orphan lock
    host_a.fs().force_unlock("/설계폴더/도면.dwg").expect("force_unlock must succeed");
    drop(bob_hold);
    let _alice_after_force = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&file_a)
        .expect("Alice must acquire lock cleanly after force_unlock");
    drop(_alice_after_force);
    println!("  [PASS] Class-1 WebDAV auto `.velolock.*` fallback + hidden listing + READONLY + force_unlock verified");

    let _ = fs::remove_file(&file_a);
    let _ = fs::remove_dir(&dir_a);
    host_a.unmount();
    host_b.unmount();
}

fn main() {
    let host_ip = std::env::args()
        .nth(1)
        .unwrap_or_else(|| String::from("192.168.0.11"));
    println!("=== VeloMount Multi-User WebDAV Locking & Conflict Live E2E Suite ({host_ip}) ===");

    test_class2_webdav_locks("basic_8081", &format!("http://{host_ip}:8081"));
    test_class2_webdav_locks("digest_8082", &format!("http://{host_ip}:8082"));
    test_if_match_conflict_backup(&format!("http://{host_ip}:8081"));
    test_class1_lockfile_fallback(&format!("http://{host_ip}:8083"));

    println!("\n=== ALL LIVE MULTI-USER WEBDAV LOCK & CONFLICT E2E TESTS PASSED! ===");
}
