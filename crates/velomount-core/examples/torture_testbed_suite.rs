// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Harsh Real-World Multi-Protocol Torture & Chaos Testbed Suite.
//!
//! Designed to run against the ephemeral GitHub Codespaces 10-protocol RAM-disk testbed
//! (or any LAN/Vultr lab) with **L2 Persistent SSD Block Cache (`DiskBlockCache`) ENABLED**
//! and short metadata TTLs to expose subtle real-world bugs that happy-path E2E tests miss:
//!
//! - **Scenario A (Same-Second Same-Size Overwrite & Delete-Recreate):**
//!   Detects L2 SSD / L1 cache poisoning (`ContentFingerprint` collisions when file size &
//!   1-second `mtime` resolution match on rapid overwrites or delete-then-recreate).
//! - **Scenario B (Office / VS Code / Excel Atomic Save Storm, no flush waits):**
//!   Rapid `tmp -> rename(replace)` and 3-way swap (`orig -> bak`, `tmp -> orig`, `del bak`)
//!   verifying Read-After-Write consistency, zero false conflict copies, and zero upload errors.
//! - **Scenario C (Mid-Upload Chaos):**
//!   Delete, parent `rmdir`, delete+recreate (same & different size), chained `rename -> append ->
//!   rename`, and reopen+mid-patch+truncate **while background uploads are still in flight**.
//! - **Scenario D (Special Chars, CJK, Case-Only Rename, Deep Tree, Non-Empty Rmdir Guard):**
//!   3 repeated rounds of deep nested folders with Korean, brackets, spaces, `#`, `%20`, `+`, `&`,
//!   case-only file/dir renames, cross-dir folder moves, non-empty `rmdir` refusal, and `remove_dir_all`.
//! - **Scenario E (Partial Mutations & Write-Through Boundaries):**
//!   0-byte files, `max_write_through_bytes` boundary (`-1`, `0`, `+1`), `set_len` shrink,
//!   zero-filled `set_len` expand, mid-offset random patch, and truncate-to-zero rewrite.
//! - **Scenario F (Multi-Thread Concurrency Storm — Explorer + Defender Simulation):**
//!   2 parallel writers + 1 Defender-like sub-chunk/full-chunk random seeker & opportunistic reader +
//!   1 Explorer directory lister & shell-spam (`desktop.ini` / `Thumbs.db`) prober.
//! - **Scenario G (Deterministic Seeded Random Oracle Fuzzing + Warm L2 & Cold Backend Verification):**
//!   Applies `--ops` identical pseudo-random filesystem mutations to a local reference Oracle
//!   directory and the live WinFsp mount, verifies L1-cleared (L2-warm) tree + SHA-256 hashes,
//!   checks zero leaked staging files, unmounts, then reconnects a **brand-new cold backend**
//!   to verify actual remote server bytes 1:1 against the Oracle.
//! - **Scenario H (WebDAV RFC 4918 Class 2 Collaborative File Lock Atomic Save Probe):**
//!   Runs atomic save, rename, and delete under `FileLockMode::Auto` to catch self-lock deadlocks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use velomount_core::{
    winfsp_dl::{FileSystemHost, MountOptions},
    ChunkCacheConfig, CloudBackend, CloudConfig, CloudProvider, DiskBlockCache,
    DiskCacheCipherMode, DiskCacheConfig, DiskCacheMasterKey, DiskCachePreset, EntryKind,
    FileLockConfig, FileLockMode, FtpBackend, FtpConfig, FtpSecurityMode, HostKeyPolicy,
    MetadataCacheConfig, NfsBackend, NfsConfig, SecretString, SftpAuth, SftpBackend, SftpConfig,
    SmbBackend, SmbConfig, StagingConfig, StorageBackend, TlsCertPolicy, VeloVfs, VeloVfsConfig,
};

const CHUNK_SIZE: usize = 1024 * 1024; // 1 MiB full blocks
const SUB_CHUNK_SIZE: usize = 256 * 1024; // 256 KiB adaptive sub-chunks
const WRITE_THROUGH_CAP: usize = 512 * 1024; // 512 KiB boundary for targeted boundary tests

#[derive(Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn gen_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut i = 0;
        while i < len {
            let v = self.next_u64().to_le_bytes();
            let take = (len - i).min(8);
            out[i..i + take].copy_from_slice(&v[..take]);
            i += take;
        }
        out
    }
}

fn gen_pattern(tag: u64, len: usize) -> Vec<u8> {
    let mut rng = SplitMix64::new(tag ^ 0xA5A5_5A5A_1234_5678);
    let mut buf = rng.gen_bytes(len);
    if len >= 16 {
        buf[0..8].copy_from_slice(&tag.to_le_bytes());
        buf[len - 8..len].copy_from_slice(&(!tag).to_le_bytes());
    } else if len > 0 {
        buf[0] = (tag & 0xFF) as u8;
    }
    buf
}

fn sha256_file(path: &Path) -> Result<(u64, String), String> {
    let mut f = File::open(path).map_err(|e| format!("open {} failed: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("read {} failed: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        total += n as u64;
    }
    let d = h.finalize();
    let mut s = String::with_capacity(64);
    for b in d {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    Ok((total, s))
}

fn first_diff_summary(expected: &[u8], actual: &[u8]) -> String {
    if expected.len() != actual.len() {
        let min_len = expected.len().min(actual.len());
        let first = expected[..min_len]
            .iter()
            .zip(&actual[..min_len])
            .position(|(a, b)| a != b);
        return format!(
            "len mismatch (expected {}, actual {}, first_byte_diff={first:?})",
            expected.len(),
            actual.len()
        );
    }
    if let Some(pos) = expected.iter().zip(actual).position(|(a, b)| a != b) {
        let end = (pos + 8).min(expected.len());
        format!(
            "len {} matched, first byte diff at offset {pos}: expected {:02x?}, actual {:02x?}",
            expected.len(),
            &expected[pos..end],
            &actual[pos..end]
        )
    } else {
        String::from("identical")
    }
}

fn env_port(var_name: &str, default_port: u16) -> u16 {
    std::env::var(var_name)
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(default_port)
}

#[derive(Default)]
struct HookRecorder {
    upload_errors: Mutex<Vec<String>>,
    upload_conflicts: Mutex<Vec<String>>,
}

impl HookRecorder {
    fn take_errors(&self) -> Vec<String> {
        let mut g = self.upload_errors.lock().unwrap();
        std::mem::take(&mut *g)
    }

    fn take_conflicts(&self) -> Vec<String> {
        let mut g = self.upload_conflicts.lock().unwrap();
        std::mem::take(&mut *g)
    }

    fn snapshot_counts(&self) -> (usize, usize) {
        (
            self.upload_errors.lock().unwrap().len(),
            self.upload_conflicts.lock().unwrap().len(),
        )
    }
}

#[derive(Debug, Default)]
struct TreeSnapshot {
    dirs: BTreeSet<String>,
    files: BTreeMap<String, (u64, String)>, // rel_path -> (len, sha256)
}

fn snapshot_local_tree(root: &Path) -> Result<TreeSnapshot, String> {
    fn walk(base: &Path, cur: &Path, out: &mut TreeSnapshot) -> Result<(), String> {
        let rd =
            fs::read_dir(cur).map_err(|e| format!("read_dir {} failed: {e}", cur.display()))?;
        for entry in rd {
            let entry = entry.map_err(|e| format!("read_dir entry error: {e}"))?;
            let path = entry.path();
            let ft = entry
                .file_type()
                .map_err(|e| format!("file_type {} failed: {e}", path.display()))?;
            let rel = path
                .strip_prefix(base)
                .map_err(|e| format!("strip_prefix failed: {e}"))?
                .to_string_lossy()
                .replace('\\', "/");
            if ft.is_dir() {
                out.dirs.insert(rel);
                walk(base, &path, out)?;
            } else if ft.is_file() {
                let (len, hash) = sha256_file(&path)?;
                out.files.insert(rel, (len, hash));
            }
        }
        Ok(())
    }

    let mut snap = TreeSnapshot::default();
    if root.exists() {
        walk(root, root, &mut snap)?;
    }
    Ok(snap)
}

fn snapshot_remote_tree<B: StorageBackend>(
    backend: &B,
    remote_root: &str,
) -> Result<TreeSnapshot, String> {
    fn walk<B: StorageBackend>(
        backend: &B,
        base: &str,
        cur: &str,
        out: &mut TreeSnapshot,
    ) -> Result<(), String> {
        let entries = backend
            .list_dir(cur)
            .map_err(|e| format!("cold list_dir({cur}) failed: {e}"))?;
        for e in entries {
            if e.name == "." || e.name == ".." {
                continue;
            }
            let full = if cur == "/" {
                format!("/{}", e.name)
            } else {
                format!("{cur}/{}", e.name)
            };
            let rel = full
                .strip_prefix(base)
                .unwrap_or(&full)
                .trim_start_matches('/')
                .to_string();
            if rel.is_empty() {
                continue;
            }
            if e.metadata.kind == EntryKind::Directory {
                out.dirs.insert(rel);
                walk(backend, base, &full, out)?;
            } else {
                let mut h = Sha256::new();
                let mut offset = 0u64;
                let mut buf = vec![0u8; 512 * 1024];
                loop {
                    let n = backend
                        .read_at(&full, offset, &mut buf)
                        .map_err(|err| format!("cold read_at({full}@{offset}) failed: {err}"))?;
                    if n == 0 {
                        break;
                    }
                    h.update(&buf[..n]);
                    offset += n as u64;
                    if offset >= e.metadata.size && n < buf.len() {
                        break;
                    }
                }
                if offset != e.metadata.size {
                    return Err(format!(
                        "cold remote size mismatch on {full}: stat.size={}, actual_read={offset}",
                        e.metadata.size
                    ));
                }
                let d = h.finalize();
                let mut hex = String::with_capacity(64);
                for b in d {
                    use std::fmt::Write as _;
                    let _ = write!(&mut hex, "{b:02x}");
                }
                out.files.insert(rel, (offset, hex));
            }
        }
        Ok(())
    }

    let mut snap = TreeSnapshot::default();
    let root = format!("/{}", remote_root.trim_matches('/'));
    if backend.stat(&root).is_ok() {
        walk(backend, &root, &root, &mut snap)?;
    }
    Ok(snap)
}

fn compare_trees(
    stage_label: &str,
    expected: &TreeSnapshot,
    actual: &TreeSnapshot,
) -> Result<(), String> {
    let mut diffs = Vec::new();
    for d in expected.dirs.difference(&actual.dirs) {
        diffs.push(format!("MISSING DIR: {d}"));
    }
    for d in actual.dirs.difference(&expected.dirs) {
        diffs.push(format!("EXTRA/GHOST DIR: {d}"));
    }
    for (k, exp_val) in &expected.files {
        match actual.files.get(k) {
            None => diffs.push(format!("MISSING FILE: {k} (expected {}B)", exp_val.0)),
            Some(act_val) if act_val != exp_val => diffs.push(format!(
                "CORRUPT FILE: {k} (expected {}B {}, actual {}B {})",
                exp_val.0,
                &exp_val.1[..12],
                act_val.0,
                &act_val.1[..12]
            )),
            Some(_) => {}
        }
    }
    for (k, act_val) in &actual.files {
        if !expected.files.contains_key(k) {
            diffs.push(format!("EXTRA/GHOST FILE: {k} ({}B)", act_val.0));
        }
    }
    if diffs.is_empty() {
        Ok(())
    } else {
        let preview: Vec<String> = diffs.iter().take(12).cloned().collect();
        Err(format!(
            "{stage_label}: {} tree discrepancies:\n    {}",
            diffs.len(),
            preview.join("\n    ")
        ))
    }
}

fn remove_remote_tree_best_effort<B: StorageBackend>(backend: &B, remote_path: &str) {
    let norm = format!("/{}", remote_path.trim_matches('/'));
    if let Ok(entries) = backend.list_dir(&norm) {
        for e in entries {
            if e.name == "." || e.name == ".." {
                continue;
            }
            let child = format!("{norm}/{}", e.name);
            if e.metadata.kind == EntryKind::Directory {
                remove_remote_tree_best_effort(backend, &child);
            } else {
                let _ = backend.remove_file(&child);
            }
        }
    }
    let _ = backend.remove_dir(&norm);
}

fn flush_and_assert_clean<B: StorageBackend>(
    host: &FileSystemHost<VeloVfs<B>>,
    disk_cache: Option<&Arc<DiskBlockCache>>,
    hooks: &HookRecorder,
    allow_conflicts: bool,
    ctx: &str,
) -> Result<(), String> {
    if !host.fs().flush_pending_uploads(Duration::from_secs(45)) {
        return Err(format!(
            "{ctx}: flush_pending_uploads timed out (pending={})",
            host.fs().pending_upload_count()
        ));
    }
    if let Some(dc) = disk_cache {
        dc.flush_blocking();
    }
    let errs = hooks.take_errors();
    if !errs.is_empty() {
        return Err(format!(
            "{ctx}: {} background upload error(s): {}",
            errs.len(),
            errs.join(" | ")
        ));
    }
    let conflicts = hooks.take_conflicts();
    if !allow_conflicts && !conflicts.is_empty() {
        return Err(format!(
            "{ctx}: {} false conflict copy(ies): {}",
            conflicts.len(),
            conflicts.join(" | ")
        ));
    }
    if let Some(dc) = disk_cache {
        let st = dc.stats();
        if st.corrupt_reads > 0 {
            return Err(format!(
                "{ctx}: L2 DiskBlockCache recorded {} corrupt_reads!",
                st.corrupt_reads
            ));
        }
    }
    Ok(())
}

// ============================================================================
// Scenario A: Same-Second Same-Size Overwrite & Delete-Recreate (L2 Cache Probe)
// ============================================================================
fn scenario_a_same_second_same_size<B: StorageBackend>(
    host: &FileSystemHost<VeloVfs<B>>,
    disk_cache: Option<&Arc<DiskBlockCache>>,
    hooks: &HookRecorder,
    base: &Path,
    seed: u64,
) -> Result<(), String> {
    let dir = base.join("sc_a_same_sec");
    fs::create_dir_all(&dir).map_err(|e| format!("create_dir_all: {e}"))?;

    for (name, size) in [
        ("same_small_300k.bin", 300 * 1024usize),
        ("same_big_1300k.bin", 1300 * 1024usize),
    ] {
        let p = dir.join(name);
        // 5 rapid overwrites with EXACT SAME SIZE inside the same wall-clock second(s)
        for round in 0..5u64 {
            let expected = gen_pattern(seed ^ (round * 1009 + size as u64), size);
            fs::write(&p, &expected)
                .map_err(|e| format!("{name} round {round} write failed: {e}"))?;
            flush_and_assert_clean(
                host,
                disk_cache,
                hooks,
                false,
                &format!("A/{name}/round{round}"),
            )?;
            // Warm L2 by reading once, then clear ONLY L1 RAM cache and read again!
            let warm_read =
                fs::read(&p).map_err(|e| format!("{name} round {round} warm read: {e}"))?;
            if warm_read != expected {
                return Err(format!(
                    "A/{name} round {round} warm read mismatch: {}",
                    first_diff_summary(&expected, &warm_read)
                ));
            }
            if let Some(dc) = disk_cache {
                dc.flush_blocking();
            }
            host.fs().clear_caches();
            let l2_or_remote = fs::read(&p)
                .map_err(|e| format!("{name} round {round} post-clear_caches read: {e}"))?;
            if l2_or_remote != expected {
                return Err(format!(
                    "A/{name} round {round} STALE READ after L1 clear (L2/fingerprint collision!): {}",
                    first_diff_summary(&expected, &l2_or_remote)
                ));
            }
        }

        // Delete and IMMEDIATELY recreate with EXACT SAME PATH & SAME SIZE & DIFFERENT BYTES!
        fs::remove_file(&p).map_err(|e| format!("A/{name} remove failed: {e}"))?;
        let recreated = gen_pattern(seed ^ 0xDEAD_BEEF ^ (size as u64), size);
        fs::write(&p, &recreated).map_err(|e| format!("A/{name} recreate write failed: {e}"))?;
        flush_and_assert_clean(host, disk_cache, hooks, false, &format!("A/{name}/recreate"))?;
        host.fs().clear_caches();
        let got = fs::read(&p).map_err(|e| format!("A/{name} recreate read failed: {e}"))?;
        if got != recreated {
            return Err(format!(
                "A/{name} STALE READ after delete+same-size recreate: {}",
                first_diff_summary(&recreated, &got)
            ));
        }
    }
    fs::remove_dir_all(&dir).map_err(|e| format!("A cleanup remove_dir_all: {e}"))?;
    flush_and_assert_clean(host, disk_cache, hooks, false, "A/cleanup")?;
    Ok(())
}

// ============================================================================
// Scenario B: Atomic Save Storm (VS Code + Excel 3-Way Swap, zero flush waits)
// ============================================================================
fn scenario_b_atomic_save_storm<B: StorageBackend>(
    host: &FileSystemHost<VeloVfs<B>>,
    disk_cache: Option<&Arc<DiskBlockCache>>,
    hooks: &HookRecorder,
    base: &Path,
    seed: u64,
) -> Result<(), String> {
    let dir = base.join("sc_b_atomic");
    fs::create_dir_all(&dir).map_err(|e| format!("create_dir_all: {e}"))?;

    // Pattern 1: VS Code / Notepad++ style `tmp -> rename(replace) -> target` (12 rapid iterations)
    let target = dir.join("문서_리포트.txt");
    let mut last_payload = gen_pattern(seed ^ 1, 16 * 1024);
    fs::write(&target, &last_payload).map_err(|e| format!("B1 initial write: {e}"))?;
    flush_and_assert_clean(host, disk_cache, hooks, false, "B1/init")?;

    let sizes = [
        16 * 1024,
        16 * 1024, // exact same size!
        64 * 1024,
        512 * 1024,
        4096,
        620 * 1024,
        620 * 1024, // exact same size > write-through cap!
        0,
        128 * 1024,
        128 * 1024,
        32 * 1024,
        750 * 1024,
    ];
    for (i, &sz) in sizes.iter().enumerate() {
        let tmp = dir.join(format!("문서_리포트.txt.tmp.{i}"));
        let payload = gen_pattern(seed ^ ((i as u64 + 10) * 7919), sz);
        fs::write(&tmp, &payload).map_err(|e| format!("B1 iter {i} write tmp: {e}"))?;
        // NO flush wait — immediately atomically replace target!
        fs::rename(&tmp, &target).map_err(|e| format!("B1 iter {i} rename(replace): {e}"))?;
        let immediate = fs::read(&target).map_err(|e| format!("B1 iter {i} immediate read: {e}"))?;
        if immediate != payload {
            return Err(format!(
                "B1 iter {i} immediate RAW mismatch: {}",
                first_diff_summary(&payload, &immediate)
            ));
        }
        last_payload = payload;
    }

    flush_and_assert_clean(host, disk_cache, hooks, false, "B1/after_storm")?;
    host.fs().clear_caches();
    let final_read = fs::read(&target).map_err(|e| format!("B1 final read: {e}"))?;
    if final_read != last_payload {
        return Err(format!(
            "B1 final post-clear read mismatch: {}",
            first_diff_summary(&last_payload, &final_read)
        ));
    }

    // Pattern 2: Microsoft Office 3-Way Swap (`tmp` write -> `orig->bak` -> `tmp->orig` -> `del bak`)
    let office = dir.join("재무계획_2027.xlsx");
    let bak = dir.join("재무계획_2027.bak");
    let mut office_payload = gen_pattern(seed ^ 200, 48 * 1024);
    fs::write(&office, &office_payload).map_err(|e| format!("B2 init write: {e}"))?;
    flush_and_assert_clean(host, disk_cache, hooks, false, "B2/init")?;

    for i in 0..6usize {
        let tmp = dir.join(format!("~WRD{i:04}.tmp"));
        let sz = if i % 2 == 0 { 48 * 1024 } else { 220 * 1024 };
        let payload = gen_pattern(seed ^ (300 + i as u64), sz);
        fs::write(&tmp, &payload).map_err(|e| format!("B2 iter {i} tmp write: {e}"))?;
        fs::rename(&office, &bak).map_err(|e| format!("B2 iter {i} orig->bak: {e}"))?;
        fs::rename(&tmp, &office).map_err(|e| format!("B2 iter {i} tmp->orig: {e}"))?;
        fs::remove_file(&bak).map_err(|e| format!("B2 iter {i} del bak: {e}"))?;
        let immediate = fs::read(&office).map_err(|e| format!("B2 iter {i} immediate read: {e}"))?;
        if immediate != payload {
            return Err(format!(
                "B2 iter {i} immediate RAW mismatch: {}",
                first_diff_summary(&payload, &immediate)
            ));
        }
        office_payload = payload;
    }

    flush_and_assert_clean(host, disk_cache, hooks, false, "B2/after_storm")?;
    host.fs().clear_caches();
    let final_office = fs::read(&office).map_err(|e| format!("B2 final read: {e}"))?;
    if final_office != office_payload {
        return Err(format!(
            "B2 final post-clear mismatch: {}",
            first_diff_summary(&office_payload, &final_office)
        ));
    }

    // Check zero stray tmp/bak/conflict files left behind!
    let mut stray = Vec::new();
    for entry in fs::read_dir(&dir).map_err(|e| format!("B read_dir: {e}"))? {
        let name = entry
            .map_err(|e| format!("B entry: {e}"))?
            .file_name()
            .to_string_lossy()
            .to_string();
        if name != "문서_리포트.txt" && name != "재무계획_2027.xlsx" {
            stray.push(name);
        }
    }
    if !stray.is_empty() {
        return Err(format!(
            "B stray/conflict/ghost files remaining in directory: {stray:?}"
        ));
    }

    fs::remove_dir_all(&dir).map_err(|e| format!("B cleanup: {e}"))?;
    flush_and_assert_clean(host, disk_cache, hooks, false, "B/cleanup")?;
    Ok(())
}

// ============================================================================
// Scenario C: Mid-Upload Chaos (Delete, Recreate, Rename-Chain, Mid-Patch)
// ============================================================================
fn scenario_c_mid_upload_chaos<B: StorageBackend>(
    host: &FileSystemHost<VeloVfs<B>>,
    disk_cache: Option<&Arc<DiskBlockCache>>,
    hooks: &HookRecorder,
    base: &Path,
    seed: u64,
) -> Result<(), String> {
    let dir = base.join("sc_c_chaos");
    fs::create_dir_all(&dir).map_err(|e| format!("create_dir_all: {e}"))?;

    // C1: Write 2.2 MiB -> NO flush -> immediately delete file + remove parent dir (ghost check!)
    let sub_c1 = dir.join("c1_ephemeral");
    fs::create_dir(&sub_c1).map_err(|e| format!("C1 mkdir: {e}"))?;
    let ghost_f = sub_c1.join("ghost_2_2m.bin");
    fs::write(&ghost_f, gen_pattern(seed ^ 1001, 2200 * 1024))
        .map_err(|e| format!("C1 write: {e}"))?;
    fs::remove_file(&ghost_f).map_err(|e| format!("C1 immediate remove_file: {e}"))?;
    fs::remove_dir(&sub_c1).map_err(|e| format!("C1 immediate remove_dir: {e}"))?;
    flush_and_assert_clean(host, disk_cache, hooks, false, "C1/flush")?;
    host.fs().clear_caches();
    if sub_c1.exists() || ghost_f.exists() {
        return Err(String::from(
            "C1 GHOST RESURRECTION: deleted file or parent dir reappeared after background upload!",
        ));
    }

    // C2: Write 2.2 MiB -> NO flush -> immediate delete -> immediate recreate (diff size & same size)
    let reborn_diff = dir.join("reborn_diff.bin");
    fs::write(&reborn_diff, gen_pattern(seed ^ 2001, 2200 * 1024))
        .map_err(|e| format!("C2 diff initial write: {e}"))?;
    fs::remove_file(&reborn_diff).map_err(|e| format!("C2 diff remove: {e}"))?;
    let diff_new = gen_pattern(seed ^ 2002, 17 * 1024);
    fs::write(&reborn_diff, &diff_new).map_err(|e| format!("C2 diff recreate: {e}"))?;

    let reborn_same = dir.join("reborn_same.bin");
    fs::write(&reborn_same, gen_pattern(seed ^ 2003, 1400 * 1024))
        .map_err(|e| format!("C2 same initial write: {e}"))?;
    fs::remove_file(&reborn_same).map_err(|e| format!("C2 same remove: {e}"))?;
    let same_new = gen_pattern(seed ^ 2004, 1400 * 1024);
    fs::write(&reborn_same, &same_new).map_err(|e| format!("C2 same recreate: {e}"))?;

    flush_and_assert_clean(host, disk_cache, hooks, false, "C2/flush")?;
    host.fs().clear_caches();
    let got_diff = fs::read(&reborn_diff).map_err(|e| format!("C2 diff read: {e}"))?;
    if got_diff != diff_new {
        return Err(format!(
            "C2 diff recreate corrupted by prior generation upload: {}",
            first_diff_summary(&diff_new, &got_diff)
        ));
    }
    let got_same = fs::read(&reborn_same).map_err(|e| format!("C2 same read: {e}"))?;
    if got_same != same_new {
        return Err(format!(
            "C2 same-size recreate corrupted by prior upload or L2 cache: {}",
            first_diff_summary(&same_new, &got_same)
        ));
    }

    // C3: Write 1.5 MiB -> NO flush -> rename A->B -> append 33 KiB to B -> rename B->C
    let chain_a = dir.join("chain_a.bin");
    let chain_b = dir.join("chain_b.bin");
    let chain_c = dir.join("chain_c.bin");
    let mut chain_expected = gen_pattern(seed ^ 3001, 1500 * 1024);
    let tail = gen_pattern(seed ^ 3002, 33 * 1024);
    fs::write(&chain_a, &chain_expected).map_err(|e| format!("C3 write A: {e}"))?;
    fs::rename(&chain_a, &chain_b).map_err(|e| format!("C3 rename A->B: {e}"))?;
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&chain_b)
            .map_err(|e| format!("C3 open B append: {e}"))?;
        f.write_all(&tail).map_err(|e| format!("C3 append B: {e}"))?;
        f.flush().map_err(|e| format!("C3 flush B: {e}"))?;
    }
    chain_expected.extend_from_slice(&tail);
    fs::rename(&chain_b, &chain_c).map_err(|e| format!("C3 rename B->C: {e}"))?;

    flush_and_assert_clean(host, disk_cache, hooks, false, "C3/flush")?;
    host.fs().clear_caches();
    if chain_a.exists() || chain_b.exists() {
        return Err(String::from(
            "C3 GHOST FILE: old source name chain_a or chain_b reappeared after rename chain!",
        ));
    }
    let got_c = fs::read(&chain_c).map_err(|e| format!("C3 read C: {e}"))?;
    if got_c != chain_expected {
        return Err(format!(
            "C3 chained rename+append mismatch: {}",
            first_diff_summary(&chain_expected, &got_c)
        ));
    }

    // C4: Write 1.6 MiB -> NO flush -> reopen R/W -> mid-offset patch + truncate to 900 KiB
    let patch_f = dir.join("patch_me.bin");
    let mut patch_expected = gen_pattern(seed ^ 4001, 1600 * 1024);
    let patch_data = gen_pattern(seed ^ 4002, 16 * 1024);
    fs::write(&patch_f, &patch_expected).map_err(|e| format!("C4 init write: {e}"))?;
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&patch_f)
            .map_err(|e| format!("C4 reopen RW: {e}"))?;
        f.seek(SeekFrom::Start(300_000))
            .map_err(|e| format!("C4 seek: {e}"))?;
        f.write_all(&patch_data)
            .map_err(|e| format!("C4 mid-patch write: {e}"))?;
        f.set_len(900_000).map_err(|e| format!("C4 set_len: {e}"))?;
        f.flush().map_err(|e| format!("C4 flush: {e}"))?;
    }
    patch_expected[300_000..300_000 + patch_data.len()].copy_from_slice(&patch_data);
    patch_expected.truncate(900_000);

    flush_and_assert_clean(host, disk_cache, hooks, false, "C4/flush")?;
    host.fs().clear_caches();
    let got_patch = fs::read(&patch_f).map_err(|e| format!("C4 read: {e}"))?;
    if got_patch != patch_expected {
        return Err(format!(
            "C4 mid-upload patch+truncate mismatch: {}",
            first_diff_summary(&patch_expected, &got_patch)
        ));
    }

    fs::remove_dir_all(&dir).map_err(|e| format!("C cleanup: {e}"))?;
    flush_and_assert_clean(host, disk_cache, hooks, false, "C/cleanup")?;
    Ok(())
}

// ============================================================================
// Scenario D: Special Chars, CJK, Case-Only Rename, Deep Tree, Non-Empty Guard
// ============================================================================
fn scenario_d_tree_and_special_chars<B: StorageBackend>(
    host: &FileSystemHost<VeloVfs<B>>,
    disk_cache: Option<&Arc<DiskBlockCache>>,
    hooks: &HookRecorder,
    base: &Path,
    seed: u64,
) -> Result<(), String> {
    let dir = base.join("sc_d_tree");
    fs::create_dir_all(&dir).map_err(|e| format!("D mkdir: {e}"))?;

        for round in 0..2u64 {
            let rdir = dir.join(format!("round_{round}"));
            let deep = rdir
                .join("한글 폴더 [2027]")
                .join("space & plus+hash#pct%20(1)")
                .join("lvl3")
                .join("lvl4");
            fs::create_dir_all(&deep).map_err(|e| format!("D r{round} create_dir_all deep: {e}"))?;

            let f_empty = deep.join("0byte.empty");
            let f_kr = deep.join("메모 한글 (최종).txt");
            let f_sp = deep.join("special #1 & + %20 [ok].dat");
            let f_big = deep.join("big_1_1m.bin");

            let p_kr = format!("round {round} 한글 UTF-8 특수문자 검증!").into_bytes();
            let p_sp = gen_pattern(seed ^ (5000 + round), 64 * 1024);
            let p_big = gen_pattern(seed ^ (6000 + round), 1100 * 1024);

        fs::write(&f_empty, b"").map_err(|e| format!("D r{round} write empty: {e}"))?;
        fs::write(&f_kr, &p_kr).map_err(|e| format!("D r{round} write kr: {e}"))?;
        fs::write(&f_sp, &p_sp).map_err(|e| format!("D r{round} write sp: {e}"))?;
        fs::write(&f_big, &p_big).map_err(|e| format!("D r{round} write big: {e}"))?;

        // Non-empty directory MUST refuse direct `remove_dir`!
        if fs::remove_dir(&deep).is_ok() {
            return Err(format!(
                "D r{round}: remove_dir SUCCEEDED on non-empty directory!"
            ));
        }

        flush_and_assert_clean(host, disk_cache, hooks, false, &format!("D/r{round}/write"))?;
        host.fs().clear_caches();

        // Verify non-empty dir guard didn't corrupt or remove contents
        if fs::read(&f_empty).map_err(|e| format!("D r{round} read empty: {e}"))? != b"" {
            return Err(format!("D r{round}: 0byte file non-empty"));
        }
        if fs::read(&f_kr).map_err(|e| format!("D r{round} read kr: {e}"))? != p_kr {
            return Err(format!("D r{round}: kr file mismatch"));
        }
        let got_sp = fs::read(&f_sp).map_err(|e| format!("D r{round} read sp: {e}"))?;
        if got_sp != p_sp {
            return Err(format!(
                "D r{round}: special-char file mismatch: {}",
                first_diff_summary(&p_sp, &got_sp)
            ));
        }
        let got_big = fs::read(&f_big).map_err(|e| format!("D r{round} read big: {e}"))?;
        if got_big != p_big {
            return Err(format!(
                "D r{round}: big deep file mismatch: {}",
                first_diff_summary(&p_big, &got_big)
            ));
        }

        // Case-only file & folder rename + cross-directory folder move
        let case_dir_a = rdir.join("AlphaDir");
        let case_dir_b = rdir.join("alphadir");
        let dest_parent = rdir.join("DestParent");
        let moved_dir = dest_parent.join("MovedAlpha");
        fs::create_dir(&case_dir_a).map_err(|e| format!("D r{round} mkdir AlphaDir: {e}"))?;
        fs::create_dir(&dest_parent).map_err(|e| format!("D r{round} mkdir DestParent: {e}"))?;
        let cf_a = case_dir_a.join("CaseFile.txt");
        let cf_b = case_dir_a.join("casefile.txt");
        let cf_data = format!("case-rename-r{round}").into_bytes();
        fs::write(&cf_a, &cf_data).map_err(|e| format!("D r{round} write CaseFile: {e}"))?;
        flush_and_assert_clean(host, disk_cache, hooks, false, &format!("D/r{round}/case_init"))?;

        fs::rename(&cf_a, &cf_b).map_err(|e| format!("D r{round} case-only file rename: {e}"))?;
        fs::rename(&case_dir_a, &case_dir_b)
            .map_err(|e| format!("D r{round} case-only dir rename: {e}"))?;
        fs::rename(&case_dir_b, &moved_dir)
            .map_err(|e| format!("D r{round} cross-dir folder move: {e}"))?;

        flush_and_assert_clean(host, disk_cache, hooks, false, &format!("D/r{round}/moved"))?;
        host.fs().clear_caches();
        let got_cf = fs::read(moved_dir.join("casefile.txt"))
            .map_err(|e| format!("D r{round} read moved casefile: {e}"))?;
        if got_cf != cf_data {
            return Err(format!("D r{round}: moved casefile mismatch"));
        }

        // Delete entire round tree and verify zero remnants (e.g. S3 virtual folder leftovers)
        fs::remove_dir_all(&rdir).map_err(|e| format!("D r{round} remove_dir_all: {e}"))?;
        flush_and_assert_clean(host, disk_cache, hooks, false, &format!("D/r{round}/del"))?;
        host.fs().clear_caches();
        if rdir.exists() {
            return Err(format!(
                "D r{round}: round directory still exists after remove_dir_all!"
            ));
        }
    }

    fs::remove_dir_all(&dir).map_err(|e| format!("D cleanup: {e}"))?;
    flush_and_assert_clean(host, disk_cache, hooks, false, "D/cleanup")?;
    Ok(())
}

// ============================================================================
// Scenario E: Partial Mutations & Write-Through Boundaries
// ============================================================================
fn scenario_e_partial_mutations<B: StorageBackend>(
    host: &FileSystemHost<VeloVfs<B>>,
    disk_cache: Option<&Arc<DiskBlockCache>>,
    hooks: &HookRecorder,
    base: &Path,
    seed: u64,
) -> Result<(), String> {
    let dir = base.join("sc_e_partial");
    fs::create_dir_all(&dir).map_err(|e| format!("E mkdir: {e}"))?;

    // Write-Through boundary files (`512 KiB - 1`, `512 KiB`, `512 KiB + 1`)
    for (idx, sz) in [
        WRITE_THROUGH_CAP - 1,
        WRITE_THROUGH_CAP,
        WRITE_THROUGH_CAP + 1,
    ]
    .iter()
    .enumerate()
    {
        let p = dir.join(format!("wt_boundary_{idx}_{sz}.bin"));
        let expected = gen_pattern(seed ^ (7000 + idx as u64), *sz);
        fs::write(&p, &expected).map_err(|e| format!("E wt write {sz}: {e}"))?;
        let immediate = fs::read(&p).map_err(|e| format!("E wt immediate read {sz}: {e}"))?;
        if immediate != expected {
            return Err(format!(
                "E wt immediate mismatch ({sz}B): {}",
                first_diff_summary(&expected, &immediate)
            ));
        }
        flush_and_assert_clean(host, disk_cache, hooks, false, &format!("E/wt_{sz}"))?;
        host.fs().clear_caches();
        let cold = fs::read(&p).map_err(|e| format!("E wt cold read {sz}: {e}"))?;
        if cold != expected {
            return Err(format!(
                "E wt post-clear mismatch ({sz}B): {}",
                first_diff_summary(&expected, &cold)
            ));
        }
    }

    // 0-byte -> 1.4 MiB -> shrink 180_000 -> zero-fill expand 1_250_000 -> mid patch -> set_len(0) -> 4096B
    let mpath = dir.join("mutate_lifecycle.bin");
    File::create(&mpath).map_err(|e| format!("E create 0B: {e}"))?;
    flush_and_assert_clean(host, disk_cache, hooks, false, "E/0b")?;
    host.fs().clear_caches();
    if !fs::read(&mpath)
        .map_err(|e| format!("E read 0B: {e}"))?
        .is_empty()
    {
        return Err(String::from("E: 0B file had non-zero length"));
    }

    let mut model = gen_pattern(seed ^ 7100, 1400 * 1024);
    fs::write(&mpath, &model).map_err(|e| format!("E write 1.4M: {e}"))?;
    flush_and_assert_clean(host, disk_cache, hooks, false, "E/1.4m")?;
    host.fs().clear_caches();
    let got = fs::read(&mpath).map_err(|e| format!("E read 1.4M: {e}"))?;
    if got != model {
        return Err(format!("E 1.4M mismatch: {}", first_diff_summary(&model, &got)));
    }

    // Shrink to 180_000
    {
        let f = OpenOptions::new()
            .write(true)
            .open(&mpath)
            .map_err(|e| format!("E open shrink: {e}"))?;
        f.set_len(180_000).map_err(|e| format!("E shrink: {e}"))?;
    }
    model.truncate(180_000);
    flush_and_assert_clean(host, disk_cache, hooks, false, "E/shrink")?;
    host.fs().clear_caches();
    let got = fs::read(&mpath).map_err(|e| format!("E read shrink: {e}"))?;
    if got != model {
        return Err(format!(
            "E shrink mismatch: {}",
            first_diff_summary(&model, &got)
        ));
    }

    // Expand to 1_250_000 (must zero-fill 180_000..1_250_000) + mid-offset patch at 500_000
    let patch = gen_pattern(seed ^ 7200, 12 * 1024);
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&mpath)
            .map_err(|e| format!("E open expand: {e}"))?;
        f.set_len(1_250_000).map_err(|e| format!("E expand: {e}"))?;
        f.seek(SeekFrom::Start(500_000))
            .map_err(|e| format!("E seek patch: {e}"))?;
        f.write_all(&patch).map_err(|e| format!("E write patch: {e}"))?;
        f.flush().map_err(|e| format!("E flush patch: {e}"))?;
    }
    model.resize(1_250_000, 0);
    model[500_000..500_000 + patch.len()].copy_from_slice(&patch);
    flush_and_assert_clean(host, disk_cache, hooks, false, "E/expand_patch")?;
    host.fs().clear_caches();
    let got = fs::read(&mpath).map_err(|e| format!("E read expand_patch: {e}"))?;
    if got != model {
        return Err(format!(
            "E expand+patch mismatch: {}",
            first_diff_summary(&model, &got)
        ));
    }

    // Truncate to 0 and rewrite 4096 bytes
    let final_4k = gen_pattern(seed ^ 7300, 4096);
    {
        let mut f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&mpath)
            .map_err(|e| format!("E open truncate: {e}"))?;
        f.write_all(&final_4k).map_err(|e| format!("E write 4k: {e}"))?;
    }
    flush_and_assert_clean(host, disk_cache, hooks, false, "E/trunc_rewrite")?;
    host.fs().clear_caches();
    let got = fs::read(&mpath).map_err(|e| format!("E read 4k: {e}"))?;
    if got != final_4k {
        return Err(format!(
            "E truncate+rewrite mismatch: {}",
            first_diff_summary(&final_4k, &got)
        ));
    }

    fs::remove_dir_all(&dir).map_err(|e| format!("E cleanup: {e}"))?;
    flush_and_assert_clean(host, disk_cache, hooks, false, "E/cleanup")?;
    Ok(())
}

// ============================================================================
// Scenario F: Multi-Thread Concurrency Storm (Explorer + Defender Simulation)
// ============================================================================
fn scenario_f_concurrency_storm<B: StorageBackend>(
    host: &FileSystemHost<VeloVfs<B>>,
    disk_cache: Option<&Arc<DiskBlockCache>>,
    hooks: &HookRecorder,
    base: &Path,
    seed: u64,
) -> Result<(), String> {
    let dir = base.join("sc_f_conc");
    fs::create_dir_all(&dir).map_err(|e| format!("F mkdir: {e}"))?;

    let shared_path = dir.join("shared_2_5m.bin");
    let shared_expected = Arc::new(gen_pattern(seed ^ 8000, 2560 * 1024));
    fs::write(&shared_path, &*shared_expected).map_err(|e| format!("F write shared: {e}"))?;
    flush_and_assert_clean(host, disk_cache, hooks, false, "F/init_shared")?;
    host.fs().clear_caches();

    let stop_flag = Arc::new(AtomicBool::new(false));
    let expected_survivors: Arc<Mutex<BTreeMap<PathBuf, Vec<u8>>>> =
        Arc::new(Mutex::new(BTreeMap::new()));

    // 2 parallel Writer threads
    let mut writer_handles = Vec::new();
    for wid in 0..2usize {
        let wdir = dir.join(format!("writer_{wid}"));
        fs::create_dir(&wdir).map_err(|e| format!("F mkdir writer_{wid}: {e}"))?;
        let survivors = expected_survivors.clone();
        let wseed = seed ^ (8100 + wid as u64 * 97);
        writer_handles.push(thread::spawn(move || -> Result<(), String> {
            let mut rng = SplitMix64::new(wseed);
            for i in 0..12usize {
                let sz = match i % 4 {
                    0 => 4 * 1024,
                    1 => 96 * 1024,
                    2 => 420 * 1024,
                    _ => 720 * 1024,
                };
                let p1 = wdir.join(format!("w{wid}_file_{i:02}.dat"));
                let p2 = wdir.join(format!("w{wid}_final_{i:02}.dat"));
                let data1 = rng.gen_bytes(sz);
                fs::write(&p1, &data1).map_err(|e| format!("W{wid} write {i}: {e}"))?;
                let raw_check = fs::read(&p1).map_err(|e| format!("W{wid} read {i}: {e}"))?;
                if raw_check != data1 {
                    return Err(format!(
                        "W{wid} iter {i} RAW mismatch ({}): {}",
                        p1.display(),
                        first_diff_summary(&data1, &raw_check)
                    ));
                }

                // Overwrite same file with updated payload then rename
                let data2 = rng.gen_bytes(sz);
                fs::write(&p1, &data2).map_err(|e| format!("W{wid} overwrite {i}: {e}"))?;
                fs::rename(&p1, &p2).map_err(|e| format!("W{wid} rename {i}: {e}"))?;

                if i % 3 == 0 {
                    fs::remove_file(&p2).map_err(|e| format!("W{wid} remove {i}: {e}"))?;
                } else {
                    survivors.lock().unwrap().insert(p2, data2);
                }
            }
            Ok(())
        }));
    }

    // Defender-like Reader / Random Sub-chunk Seeker thread
    let reader_stop = stop_flag.clone();
    let reader_shared = shared_path.clone();
    let reader_exp = shared_expected.clone();
    let reader_dir = dir.clone();
    let reader_handle = thread::spawn(move || -> Result<(), String> {
        let mut rng = SplitMix64::new(seed ^ 8500);
        let mut seeks = 0usize;
        while !reader_stop.load(Ordering::Relaxed) || seeks < 25 {
            // Random seek across sub-chunk (256 KiB) and full-chunk (1 MiB) boundaries
            let mut f =
                File::open(&reader_shared).map_err(|e| format!("F reader open shared: {e}"))?;
            let max_off = reader_exp.len() - 32 * 1024;
            let off = rng.range(max_off);
            let len = 4096 + rng.range(24 * 1024);
            let mut buf = vec![0u8; len];
            f.seek(SeekFrom::Start(off as u64))
                .map_err(|e| format!("F reader seek: {e}"))?;
            f.read_exact(&mut buf)
                .map_err(|e| format!("F reader read_exact: {e}"))?;
            if buf[..] != reader_exp[off..off + len] {
                return Err(format!(
                    "F reader byte corruption at offset {off} len {len}!"
                ));
            }

            // Opportunistically peek into writer_0 files (simulates Defender scanning newly written files)
            if let Ok(rd) = fs::read_dir(reader_dir.join("writer_0")) {
                if let Some(Ok(ent)) = rd.into_iter().next() {
                    if let Ok(mut wf) = File::open(ent.path()) {
                        let mut sniff = [0u8; 4096];
                        let _ = wf.read(&mut sniff);
                    }
                }
            }

            seeks += 1;
            if seeks >= 60 && reader_stop.load(Ordering::Relaxed) {
                break;
            }
        }
        Ok(())
    });

    // Explorer Lister + Shell Spam Prober thread
    let lister_stop = stop_flag.clone();
    let lister_dir = dir.clone();
    let lister_handle = thread::spawn(move || -> Result<(), String> {
        let mut rounds = 0usize;
        while !lister_stop.load(Ordering::Relaxed) || rounds < 20 {
            let _ = fs::read_dir(&lister_dir).map(|rd| rd.count());
            let _ = fs::read_dir(lister_dir.join("writer_0")).map(|rd| rd.count());
            let _ = fs::read_dir(lister_dir.join("writer_1")).map(|rd| rd.count());
            // Explorer shell metadata probe spam
            let _ = fs::metadata(lister_dir.join("desktop.ini"));
            let _ = fs::metadata(lister_dir.join("Thumbs.db"));
            let _ = fs::metadata(lister_dir.join("Folder.jpg"));
            rounds += 1;
            thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    });

    let mut errors = Vec::new();
    for (idx, h) in writer_handles.into_iter().enumerate() {
        match h.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => errors.push(format!("writer_{idx}: {e}")),
            Err(_) => errors.push(format!("writer_{idx}: PANICKED")),
        }
    }
    stop_flag.store(true, Ordering::Relaxed);
    match reader_handle.join() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => errors.push(format!("reader: {e}")),
        Err(_) => errors.push(String::from("reader: PANICKED")),
    }
    match lister_handle.join() {
        Ok(Ok(())) => {}
        Ok(Err(e)) => errors.push(format!("lister: {e}")),
        Err(_) => errors.push(String::from("lister: PANICKED")),
    }
    if !errors.is_empty() {
        return Err(format!("F thread errors: {}", errors.join(" | ")));
    }

    flush_and_assert_clean(host, disk_cache, hooks, false, "F/flush")?;
    host.fs().clear_caches();

    // Verify every surviving writer file after cache clear!
    let survivors = expected_survivors.lock().unwrap();
    for (p, exp) in survivors.iter() {
        let got = fs::read(p).map_err(|e| format!("F verify read {}: {e}", p.display()))?;
        if &got != exp {
            return Err(format!(
                "F survivor {} corrupted: {}",
                p.display(),
                first_diff_summary(exp, &got)
            ));
        }
    }
    drop(survivors);

    fs::remove_dir_all(&dir).map_err(|e| format!("F cleanup: {e}"))?;
    flush_and_assert_clean(host, disk_cache, hooks, false, "F/cleanup")?;
    Ok(())
}

// ============================================================================
// Scenario G: Deterministic Seeded Random Oracle Fuzzing
// ============================================================================
fn collect_oracle_paths(root: &Path) -> (Vec<String>, Vec<String>) {
    fn walk(base: &Path, cur: &Path, dirs: &mut Vec<String>, files: &mut Vec<String>) {
        let Ok(rd) = fs::read_dir(cur) else {
            return;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let p = ent.path();
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            let Ok(rel) = p.strip_prefix(base) else {
                continue;
            };
            let rel_s = rel.to_string_lossy().replace('\\', "/");
            if ft.is_dir() {
                dirs.push(rel_s);
                walk(base, &p, dirs, files);
            } else if ft.is_file() {
                files.push(rel_s);
            }
        }
    }
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    walk(root, root, &mut dirs, &mut files);
    (dirs, files)
}

fn rand_name(rng: &mut SplitMix64, prefix: &str, is_dir: bool) -> String {
    let idx = rng.next_u64() % 100_000;
    let style = rng.range(5);
    let ext = if is_dir { "" } else { ".dat" };
    match style {
        0 => format!("{prefix}_{idx}{ext}"),
        1 => format!("한글_{prefix}_{idx}{ext}"),
        2 => format!("{prefix} [공백 & +]{idx}{ext}"),
        3 => format!("{prefix}_#pct%20_{idx}{ext}"),
        _ => format!("MixCase_{prefix}_{idx}{ext}"),
    }
}

fn rand_file_size(rng: &mut SplitMix64) -> usize {
    match rng.range(10) {
        0 => 0,
        1..=4 => 1 + rng.range(64 * 1024),
        5..=7 => 80 * 1024 + rng.range(300 * 1024),
        8 => WRITE_THROUGH_CAP + rng.range(16 * 1024),
        _ => 1100 * 1024 + rng.range(400 * 1024),
    }
}

fn path_depth(rel: &str) -> usize {
    if rel.is_empty() {
        0
    } else {
        rel.split('/').count()
    }
}

fn scenario_g_oracle_fuzz<B: StorageBackend>(
    host: &FileSystemHost<VeloVfs<B>>,
    disk_cache: Option<&Arc<DiskBlockCache>>,
    hooks: &HookRecorder,
    mount_dir: &Path,
    oracle_dir: &Path,
    seed: u64,
    ops: usize,
) -> Result<(), String> {
    fs::create_dir_all(mount_dir).map_err(|e| format!("G mkdir mount: {e}"))?;
    fs::create_dir_all(oracle_dir).map_err(|e| format!("G mkdir oracle: {e}"))?;

    let mut rng = SplitMix64::new(seed ^ 0x9999_AAAA_5555_1111);
    let mut trace: Vec<String> = Vec::with_capacity(ops);

    for step in 0..ops {
        let (dirs, files) = collect_oracle_paths(oracle_dir);
        let op = rng.range(100);

        let desc = if files.len() < 4 || op < 22 {
            // 1. Create new file
            let parent = if dirs.is_empty() || rng.range(3) == 0 {
                String::new()
            } else {
                dirs[rng.range(dirs.len())].clone()
            };
            let leaf = rand_name(&mut rng, &format!("f{step}"), false);
            let rel = if parent.is_empty() {
                leaf
            } else {
                format!("{parent}/{leaf}")
            };
            let sz = rand_file_size(&mut rng);
            let data = rng.gen_bytes(sz);
            fs::write(oracle_dir.join(&rel), &data).map_err(|e| format!("G[{step}] oracle write: {e}"))?;
            fs::write(mount_dir.join(&rel), &data)
                .map_err(|e| format!("G[{step}] CREATE {rel} ({sz}B) failed: {e}"))?;
            format!("CREATE {rel} ({sz}B)")
        } else if op < 38 && !files.is_empty() {
            // 2. Full overwrite (35% exact same size!)
            let rel = files[rng.range(files.len())].clone();
            let old_len = fs::metadata(oracle_dir.join(&rel))
                .map(|m| m.len() as usize)
                .unwrap_or(0);
            let same_sz = rng.range(100) < 35;
            let sz = if same_sz { old_len } else { rand_file_size(&mut rng) };
            let data = rng.gen_bytes(sz);
            fs::write(oracle_dir.join(&rel), &data).map_err(|e| format!("G[{step}] oracle ow: {e}"))?;
            fs::write(mount_dir.join(&rel), &data)
                .map_err(|e| format!("G[{step}] OVERWRITE {rel} ({old_len}->{sz}B) failed: {e}"))?;
            format!("OVERWRITE {rel} ({old_len}->{sz}B)")
        } else if op < 49 && !files.is_empty() {
            // 3. Append bytes
            let rel = files[rng.range(files.len())].clone();
            let add_sz = 1 + rng.range(96 * 1024);
            let data = rng.gen_bytes(add_sz);
            for (tag, root) in [("oracle", oracle_dir), ("mount", mount_dir)] {
                let mut f = OpenOptions::new()
                    .append(true)
                    .open(root.join(&rel))
                    .map_err(|e| format!("G[{step}] {tag} open append {rel}: {e}"))?;
                f.write_all(&data)
                    .map_err(|e| format!("G[{step}] {tag} append {rel}: {e}"))?;
            }
            format!("APPEND {rel} (+{add_sz}B)")
        } else if op < 59 && !files.is_empty() {
            // 4. Mid-offset random patch
            let rel = files[rng.range(files.len())].clone();
            let cur_len = fs::metadata(oracle_dir.join(&rel))
                .map(|m| m.len())
                .unwrap_or(0);
            let off = if cur_len == 0 {
                0
            } else {
                rng.next_u64() % (cur_len + 4096)
            };
            let patch_len = 1 + rng.range(48 * 1024);
            let data = rng.gen_bytes(patch_len);
            for (tag, root) in [("oracle", oracle_dir), ("mount", mount_dir)] {
                let mut f = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(root.join(&rel))
                    .map_err(|e| format!("G[{step}] {tag} open patch {rel}: {e}"))?;
                f.seek(SeekFrom::Start(off))
                    .map_err(|e| format!("G[{step}] {tag} seek {rel}@{off}: {e}"))?;
                f.write_all(&data)
                    .map_err(|e| format!("G[{step}] {tag} patch {rel}@{off}: {e}"))?;
            }
            format!("PATCH {rel} @{off} ({patch_len}B)")
        } else if op < 68 && !files.is_empty() {
            // 5. Truncate / Expand via set_len
            let rel = files[rng.range(files.len())].clone();
            let new_len = match rng.range(5) {
                0 => 0u64,
                1 => (1 + rng.range(32 * 1024)) as u64,
                2 => (64 * 1024 + rng.range(256 * 1024)) as u64,
                3 => (600 * 1024 + rng.range(500 * 1024)) as u64,
                _ => (1100 * 1024 + rng.range(300 * 1024)) as u64,
            };
            for (tag, root) in [("oracle", oracle_dir), ("mount", mount_dir)] {
                let f = OpenOptions::new()
                    .write(true)
                    .open(root.join(&rel))
                    .map_err(|e| format!("G[{step}] {tag} open set_len {rel}: {e}"))?;
                f.set_len(new_len)
                    .map_err(|e| format!("G[{step}] {tag} set_len {rel}->{new_len}: {e}"))?;
            }
            format!("SET_LEN {rel} -> {new_len}B")
        } else if op < 78 && !files.is_empty() {
            // 6. Rename file (either fresh name or replace existing file!)
            let src = files[rng.range(files.len())].clone();
            let dst = if files.len() >= 2 && rng.range(100) < 40 {
                let mut cand = files[rng.range(files.len())].clone();
                if cand == src {
                    cand = format!("r_{step}_{}", rand_name(&mut rng, "mv", false));
                }
                cand
            } else {
                let parent = if dirs.is_empty() || rng.range(3) == 0 {
                    String::new()
                } else {
                    dirs[rng.range(dirs.len())].clone()
                };
                let leaf = rand_name(&mut rng, &format!("mv{step}"), false);
                if parent.is_empty() {
                    leaf
                } else {
                    format!("{parent}/{leaf}")
                }
            };
            fs::rename(oracle_dir.join(&src), oracle_dir.join(&dst))
                .map_err(|e| format!("G[{step}] oracle rename {src}->{dst}: {e}"))?;
            fs::rename(mount_dir.join(&src), mount_dir.join(&dst))
                .map_err(|e| format!("G[{step}] RENAME_FILE {src} -> {dst} failed: {e}"))?;
            format!("RENAME_FILE {src} -> {dst}")
        } else if op < 85 && files.len() > 2 {
            // 7. Delete file
            let rel = files[rng.range(files.len())].clone();
            fs::remove_file(oracle_dir.join(&rel))
                .map_err(|e| format!("G[{step}] oracle del {rel}: {e}"))?;
            fs::remove_file(mount_dir.join(&rel))
                .map_err(|e| format!("G[{step}] DEL_FILE {rel} failed: {e}"))?;
            format!("DEL_FILE {rel}")
        } else if op < 92 && dirs.len() < 12 {
            // 8. Create directory (max depth 4)
            let eligible_parents: Vec<&String> =
                dirs.iter().filter(|d| path_depth(d) < 3).collect();
            let parent = if eligible_parents.is_empty() || rng.range(3) == 0 {
                String::new()
            } else {
                eligible_parents[rng.range(eligible_parents.len())].clone()
            };
            let leaf = rand_name(&mut rng, &format!("d{step}"), true);
            let rel = if parent.is_empty() {
                leaf
            } else {
                format!("{parent}/{leaf}")
            };
            fs::create_dir(oracle_dir.join(&rel))
                .map_err(|e| format!("G[{step}] oracle mkdir {rel}: {e}"))?;
            fs::create_dir(mount_dir.join(&rel))
                .map_err(|e| format!("G[{step}] MKDIR {rel} failed: {e}"))?;
            format!("MKDIR {rel}")
        } else if op < 96 && !dirs.is_empty() {
            // 9. Rename / Move directory (avoid moving into itself)
            let src = dirs[rng.range(dirs.len())].clone();
            let safe_parents: Vec<String> = dirs
                .iter()
                .filter(|d| {
                    **d != src
                        && !d.starts_with(&format!("{src}/"))
                        && path_depth(d) < 2
                })
                .cloned()
                .collect();
            let parent = if safe_parents.is_empty() || rng.range(2) == 0 {
                String::new()
            } else {
                safe_parents[rng.range(safe_parents.len())].clone()
            };
            let leaf = rand_name(&mut rng, &format!("dmv{step}"), true);
            let dst = if parent.is_empty() {
                leaf
            } else {
                format!("{parent}/{leaf}")
            };
            fs::rename(oracle_dir.join(&src), oracle_dir.join(&dst))
                .map_err(|e| format!("G[{step}] oracle dir rename {src}->{dst}: {e}"))?;
            fs::rename(mount_dir.join(&src), mount_dir.join(&dst))
                .map_err(|e| format!("G[{step}] RENAME_DIR {src} -> {dst} failed: {e}"))?;
            format!("RENAME_DIR {src} -> {dst}")
        } else if !dirs.is_empty() {
            // 10. Remove directory (remove_dir_all)
            let rel = dirs[rng.range(dirs.len())].clone();
            fs::remove_dir_all(oracle_dir.join(&rel))
                .map_err(|e| format!("G[{step}] oracle rmdir_all {rel}: {e}"))?;
            fs::remove_dir_all(mount_dir.join(&rel))
                .map_err(|e| format!("G[{step}] RMDIR_ALL {rel} failed: {e}"))?;
            format!("RMDIR_ALL {rel}")
        } else {
            String::from("NOOP")
        };

        trace.push(format!("#{step:03}: {desc}"));

        // Every 12 steps, force L1 cache clear + immediate spot-check 2 files against Oracle!
        if (step + 1) % 12 == 0 {
            if let Some(dc) = disk_cache {
                dc.flush_blocking();
            }
            host.fs().clear_caches();
            let (_, cur_files) = collect_oracle_paths(oracle_dir);
            for _ in 0..2.min(cur_files.len()) {
                let pick = &cur_files[rng.range(cur_files.len())];
                let exp = fs::read(oracle_dir.join(pick))
                    .map_err(|e| format!("G[{step}] oracle spot read {pick}: {e}"))?;
                let act = fs::read(mount_dir.join(pick)).map_err(|e| {
                    format!(
                        "G[{step}] spot read {pick} failed: {e}\n  recent ops: {:?}",
                        &trace[trace.len().saturating_sub(8)..]
                    )
                })?;
                if act != exp {
                    return Err(format!(
                        "G[{step}] SPOT CHECK MISMATCH on {pick}: {}\n  recent ops: {:?}",
                        first_diff_summary(&exp, &act),
                        &trace[trace.len().saturating_sub(10)..]
                    ));
                }
            }
        }
    }

    // Final Warm (L1 cleared, L2 active) full tree + SHA-256 comparison!
    flush_and_assert_clean(host, disk_cache, hooks, false, "G/final_flush")?;
    host.fs().clear_caches();

    let oracle_snap = snapshot_local_tree(oracle_dir)?;
    let warm_snap = snapshot_local_tree(mount_dir)?;
    compare_trees("G/Warm-L2-TreeCheck", &oracle_snap, &warm_snap).map_err(|e| {
        format!(
            "{e}\n  last 15 ops: {:?}",
            &trace[trace.len().saturating_sub(15)..]
        )
    })?;

    Ok(())
}

// ============================================================================
// Scenario H: WebDAV RFC 4918 Class 2 Collaborative Lock Atomic Save Probe
// ============================================================================
fn scenario_h_webdav_lock_probe(
    label: &str,
    backend: Arc<CloudBackend>,
    disk_cache: Option<Arc<DiskBlockCache>>,
    seed: u64,
) -> Result<(), String> {
    let hooks = Arc::new(HookRecorder::default());
    let h_err = hooks.clone();
    let h_conf = hooks.clone();
    let stage_dir = std::env::temp_dir().join(format!(
        "velomount_torture_stage_lock_{}_{}",
        std::process::id(),
        label
    ));
    let _ = fs::remove_dir_all(&stage_dir);

    let cfg = VeloVfsConfig {
        volume_label: format!("{label}_lock"),
        metadata_cache: MetadataCacheConfig {
            entry_ttl: Duration::from_secs(1),
            dir_ttl: Duration::from_secs(1),
            shell_negative_ttl: Duration::from_secs(1),
            ..MetadataCacheConfig::default()
        },
        chunk_cache: ChunkCacheConfig {
            chunk_size: CHUNK_SIZE,
            sub_chunk_size: SUB_CHUNK_SIZE,
            max_write_through_bytes: WRITE_THROUGH_CAP,
            max_cache_bytes: 16 * 1024 * 1024,
            read_ahead_chunks: 2,
            prefetch_workers: 2,
            disk_cache: disk_cache.clone(),
            disk_cache_namespace: format!("torture-{label}-lock"),
            ..ChunkCacheConfig::default()
        },
        staging: StagingConfig {
            staging_dir: Some(stage_dir.clone()),
            min_free_disk_bytes: 0,
            on_upload_error: Some(Arc::new(move |p, e| {
                h_err.upload_errors.lock().unwrap().push(format!("{p}: {e}"));
            })),
            on_upload_conflict: Some(Arc::new(move |o, b, r| {
                h_conf
                    .upload_conflicts
                    .lock()
                    .unwrap()
                    .push(format!("{o}->{b} ({r})"));
            })),
            ..StagingConfig::default()
        },
        file_lock: FileLockConfig {
            mode: FileLockMode::Auto,
            owner_label: String::from("TortureUser@LabPC"),
            lease_ttl_secs: 60,
            ..FileLockConfig::default()
        },
        ..VeloVfsConfig::default()
    };

    let vfs = VeloVfs::new(backend, cfg).map_err(|e| format!("H VeloVfs::new: {e}"))?;
    let mut host = FileSystemHost::new(
        vfs,
        MountOptions::network(
            "velomount",
            format!("{label}_lock_{}", std::process::id()),
        )
            .with_file_system_name("VeloDAVLock")
            .with_file_info_timeout_ms(0),
    )
    .map_err(|e| format!("H FileSystemHost::new: {e}"))?;
    let mp = host.mount(None).map_err(|e| format!("H mount: {e}"))?;
    let root = PathBuf::from(format!("{mp}\\"));
    let dir = root.join(format!("torture_lock_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);

    let res = (|| -> Result<(), String> {
        fs::create_dir(&dir).map_err(|e| format!("H mkdir: {e}"))?;
        let doc = dir.join("팀공유문서.docx");
        let mut expected = gen_pattern(seed ^ 9001, 32 * 1024);
        fs::write(&doc, &expected).map_err(|e| format!("H init write: {e}"))?;
        flush_and_assert_clean(&host, disk_cache.as_ref(), &hooks, false, "H/init")?;

        // Rapid in-place edits + atomic save replacements under active RFC 4918 WebDAV LOCK!
        for i in 0..6u64 {
            let payload = gen_pattern(seed ^ (9100 + i), (24 + i as usize * 16) * 1024);
            if i % 2 == 0 {
                fs::write(&doc, &payload).map_err(|e| format!("H iter {i} overwrite: {e}"))?;
            } else {
                let tmp = dir.join(format!("~locktmp_{i}.tmp"));
                fs::write(&tmp, &payload).map_err(|e| format!("H iter {i} tmp write: {e}"))?;
                fs::rename(&tmp, &doc).map_err(|e| format!("H iter {i} atomic replace: {e}"))?;
            }
            expected = payload;
        }
        flush_and_assert_clean(&host, disk_cache.as_ref(), &hooks, false, "H/atomic")?;
        host.fs().clear_caches();
        let got = fs::read(&doc).map_err(|e| format!("H readback: {e}"))?;
        if got != expected {
            return Err(format!(
                "H lock readback mismatch: {}",
                first_diff_summary(&expected, &got)
            ));
        }
        // Rename then delete locked-history document
        let doc2 = dir.join("팀공유문서_완료.docx");
        fs::rename(&doc, &doc2).map_err(|e| format!("H rename: {e}"))?;
        fs::remove_file(&doc2).map_err(|e| format!("H remove: {e}"))?;
        fs::remove_dir(&dir).map_err(|e| format!("H rmdir: {e}"))?;
        flush_and_assert_clean(&host, disk_cache.as_ref(), &hooks, false, "H/cleanup")?;
        Ok(())
    })();

    let _ = host.fs().flush_pending_uploads(Duration::from_secs(10));
    host.unmount();
    let _ = fs::remove_dir_all(&stage_dir);
    res
}

// ============================================================================
// Scenario A2: True L2 SSD Hit + Same-Second Same-Size Stale-Read Remount Probe
// ============================================================================
fn scenario_a2_true_l2_remount_probe<B, F>(
    proto_name: &str,
    fs_name: &str,
    connect_fn: &F,
    disk_cache: &Arc<DiskBlockCache>,
    seed: u64,
) -> Result<(), String>
where
    B: StorageBackend,
    F: Fn() -> Result<B, String>,
{
    let ns = format!("torture-l2probe-{proto_name}-{}", std::process::id());
    let run_dir_name = format!("torture_l2_{proto_name}_{}", std::process::id());
    let sz = 300 * 1024usize;
    let static_bytes = gen_pattern(seed ^ 0xAA01, sz);
    let v1_bytes = gen_pattern(seed ^ 0xAA02, sz);
    let v2_bytes = gen_pattern(seed ^ 0xAA03, sz);
    let v3_bytes = gen_pattern(seed ^ 0xAA04, sz);

    type MountedProbe<B> = (FileSystemHost<VeloVfs<B>>, PathBuf, Arc<HookRecorder>);
    let make_mount = |tag: &str| -> Result<MountedProbe<B>, String> {
        let b = Arc::new(connect_fn()?);
        let hooks = Arc::new(HookRecorder::default());
        let h_err = hooks.clone();
        let stage_dir = std::env::temp_dir().join(format!(
            "velomount_torture_l2stage_{}_{}_{}",
            std::process::id(),
            proto_name,
            tag
        ));
        let _ = fs::remove_dir_all(&stage_dir);
        let cfg = VeloVfsConfig {
            volume_label: format!("L2_{proto_name}"),
            metadata_cache: MetadataCacheConfig {
                entry_ttl: Duration::from_secs(1),
                dir_ttl: Duration::from_secs(1),
                shell_negative_ttl: Duration::from_secs(1),
                ..MetadataCacheConfig::default()
            },
            chunk_cache: ChunkCacheConfig {
                chunk_size: CHUNK_SIZE,
                sub_chunk_size: SUB_CHUNK_SIZE,
                max_write_through_bytes: WRITE_THROUGH_CAP,
                max_cache_bytes: 16 * 1024 * 1024,
                read_ahead_chunks: 1,
                prefetch_workers: 1,
                disk_cache: Some(disk_cache.clone()),
                disk_cache_namespace: ns.clone(),
                ..ChunkCacheConfig::default()
            },
            staging: StagingConfig {
                staging_dir: Some(stage_dir),
                min_free_disk_bytes: 0,
                on_upload_error: Some(Arc::new(move |p, e| {
                    h_err.upload_errors.lock().unwrap().push(format!("{p}: {e}"));
                })),
                ..StagingConfig::default()
            },
            ..VeloVfsConfig::default()
        };
        let vfs = VeloVfs::new(b, cfg).map_err(|e| format!("A2({tag}) VeloVfs::new: {e}"))?;
        let mut host = FileSystemHost::new(
            vfs,
            MountOptions::network(
                "velomount",
                format!("l2_{proto_name}_{tag}_{}", std::process::id()),
            )
                .with_file_system_name(fs_name)
                .with_file_info_timeout_ms(0),
        )
        .map_err(|e| format!("A2({tag}) FileSystemHost: {e}"))?;
        let mp = host.mount(None).map_err(|e| format!("A2({tag}) mount: {e}"))?;
        Ok((host, PathBuf::from(format!("{mp}\\")), hooks))
    };

    // Mount 1: seed static + v1 -> unmount (L1 gone, L2 kept!) -> Mount 2 reads static & v1 into L2
    // -> Mount 2 IMMEDIATELY overwrites v1 -> v2 (same size, same second!) -> unmount (L2 kept!)
    {
        let (mut host1, root1, hooks1) = make_mount("m1")?;
        let d1 = root1.join(&run_dir_name);
        let _ = fs::remove_dir_all(&d1);
        let r1 = (|| -> Result<(), String> {
            fs::create_dir(&d1).map_err(|e| format!("A2 m1 mkdir: {e}"))?;
            fs::write(d1.join("static.bin"), &static_bytes)
                .map_err(|e| format!("A2 m1 write static: {e}"))?;
            fs::write(d1.join("hot_same_sec.bin"), &v1_bytes)
                .map_err(|e| format!("A2 m1 write v1: {e}"))?;
            flush_and_assert_clean(&host1, Some(disk_cache), &hooks1, false, "A2/m1")?;
            Ok(())
        })();
        host1.unmount();
        r1?;
    }

    // Mount 2: Cold L1 read populates L2 with authoritative remote mtime/etag for BOTH files,
    // then immediately overwrites `hot_same_sec.bin` with EXACT SAME SIZE `v2_bytes`!
    {
        let (mut host2, root2, hooks2) = make_mount("m2")?;
        let d2 = root2.join(&run_dir_name);
        let r2 = (|| -> Result<(), String> {
            let s_got = fs::read(d2.join("static.bin")).map_err(|e| format!("A2 m2 read static: {e}"))?;
            if s_got != static_bytes {
                return Err(format!("A2 m2 static mismatch: {}", first_diff_summary(&static_bytes, &s_got)));
            }
            let v1_got = fs::read(d2.join("hot_same_sec.bin")).map_err(|e| format!("A2 m2 read v1: {e}"))?;
            if v1_got != v1_bytes {
                return Err(format!("A2 m2 v1 mismatch: {}", first_diff_summary(&v1_bytes, &v1_got)));
            }
            disk_cache.flush_blocking();

            // Also align to the start of a wall-clock second and perform a rapid same-second
            // double-write (300 KiB -> exact same 300 KiB) so servers with 1-second mtime
            // granularity (SFTP/FTP/Apache mod_dav) are forced to test L2 fingerprint collision!
            let sub_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_millis();
            if sub_ms > 150 {
                thread::sleep(Duration::from_millis((1020 - sub_ms) as u64));
            }
            let same_sec_p = d2.join("same_sec_double.bin");
            fs::write(&same_sec_p, &v1_bytes).map_err(|e| format!("A2 m2 same_sec v1: {e}"))?;
            flush_and_assert_clean(&host2, Some(disk_cache), &hooks2, false, "A2/m2_ss1")?;
            fs::write(&same_sec_p, &v2_bytes).map_err(|e| format!("A2 m2 same_sec v2: {e}"))?;
            flush_and_assert_clean(&host2, Some(disk_cache), &hooks2, false, "A2/m2_ss2")?;

            // Rapidly overwrite `hot_same_sec.bin` with EXACT SAME SIZE (`v2_bytes`) without `clear_caches()`!
            fs::write(d2.join("hot_same_sec.bin"), &v2_bytes)
                .map_err(|e| format!("A2 m2 overwrite v2: {e}"))?;
            flush_and_assert_clean(&host2, Some(disk_cache), &hooks2, false, "A2/m2_ow")?;
            Ok(())
        })();
        host2.unmount();
        r2?;
    }

    // Mount 3: Fresh L1 RAM, SAME persistent L2 SSD cache!
    // 1) Reading `static.bin` MUST increment L2 SSD `hits` (proving L2 cache is genuinely active).
    // 2) Reading `hot_same_sec.bin` and `same_sec_double.bin` MUST return `v2_bytes` (NOT stale `v1_bytes`!).
    // 3) Then delete + immediately recreate same size `v3_bytes` -> unmount!
    let hits_before = disk_cache.stats().hits;
    {
        let (mut host3, root3, hooks3) = make_mount("m3")?;
        let d3 = root3.join(&run_dir_name);
        let r3 = (|| -> Result<(), String> {
            let s_got = fs::read(d3.join("static.bin")).map_err(|e| format!("A2 m3 read static: {e}"))?;
            if s_got != static_bytes {
                return Err(format!("A2 m3 static L2 read corrupted: {}", first_diff_summary(&static_bytes, &s_got)));
            }
            let hits_after = disk_cache.stats().hits;
            if hits_after <= hits_before {
                return Err(format!(
                    "A2 m3 expected L2 SSD HIT on static.bin, but hits stayed {hits_before}->{hits_after}!"
                ));
            }

            let ss_got = fs::read(d3.join("same_sec_double.bin"))
                .map_err(|e| format!("A2 m3 read same_sec_double: {e}"))?;
            if ss_got != v2_bytes {
                return Err(format!(
                    "A2 m3 L2 STALE READ on same-second double-write (returned v1? {}): {}",
                    ss_got == v1_bytes,
                    first_diff_summary(&v2_bytes, &ss_got)
                ));
            }

            let v2_got = fs::read(d3.join("hot_same_sec.bin")).map_err(|e| format!("A2 m3 read v2: {e}"))?;
            if v2_got != v2_bytes {
                return Err(format!(
                    "A2 m3 L2 STALE READ after same-size overwrite (returned v1? {}): {}",
                    v2_got == v1_bytes,
                    first_diff_summary(&v2_bytes, &v2_got)
                ));
            }
            disk_cache.flush_blocking();

            // Delete and immediately recreate with EXACT SAME PATH & SAME SIZE (`v3_bytes`)
            fs::remove_file(d3.join("hot_same_sec.bin"))
                .map_err(|e| format!("A2 m3 remove: {e}"))?;
            fs::write(d3.join("hot_same_sec.bin"), &v3_bytes)
                .map_err(|e| format!("A2 m3 recreate v3: {e}"))?;
            flush_and_assert_clean(&host3, Some(disk_cache), &hooks3, false, "A2/m3_recreate")?;
            Ok(())
        })();
        host3.unmount();
        r3?;
    }

    // Mount 4: Fresh L1 RAM, SAME L2 SSD cache -> verify `hot_same_sec.bin == v3_bytes`, then cleanup!
    {
        let (mut host4, root4, hooks4) = make_mount("m4")?;
        let d4 = root4.join(&run_dir_name);
        let r4 = (|| -> Result<(), String> {
            let v3_got = fs::read(d4.join("hot_same_sec.bin")).map_err(|e| format!("A2 m4 read v3: {e}"))?;
            if v3_got != v3_bytes {
                return Err(format!(
                    "A2 m4 L2 STALE READ after delete+same-size recreate (returned v2? {}): {}",
                    v3_got == v2_bytes,
                    first_diff_summary(&v3_bytes, &v3_got)
                ));
            }
            fs::remove_dir_all(&d4).map_err(|e| format!("A2 m4 cleanup: {e}"))?;
            flush_and_assert_clean(&host4, Some(disk_cache), &hooks4, false, "A2/m4_cleanup")?;
            Ok(())
        })();
        host4.unmount();
        r4?;
    }
    let _ = disk_cache.clear_namespace(&ns);
    Ok(())
}

// ============================================================================
// Per-Protocol Runner Orchestrating All Scenarios + Cold Fresh-Backend Audit
// ============================================================================
struct ProtocolReport {
    name: String,
    passed: usize,
    failed: Vec<(String, String)>,
    elapsed: Duration,
}

fn run_protocol_torture<B, F>(
    proto_name: &str,
    fs_name: &str,
    connect_fn: F,
    disk_cache: Option<Arc<DiskBlockCache>>,
    seed: u64,
    ops: usize,
    stop_on_fail: bool,
) -> ProtocolReport
where
    B: StorageBackend,
    F: Fn() -> Result<B, String>,
{
    let t_start = Instant::now();
    let mut report = ProtocolReport {
        name: proto_name.to_string(),
        passed: 0,
        failed: Vec::new(),
        elapsed: Duration::ZERO,
    };

    println!(
        "\n==============================================================================="
    );
    println!(
        " [TORTURE] {proto_name} | L2_SSD={} | seed=0x{seed:016X} | fuzz_ops={ops}",
        if disk_cache.is_some() { "ON(AEAD)" } else { "OFF" }
    );
    println!(
        "==============================================================================="
    );

    if let Some(ref dc) = disk_cache {
        let st = Instant::now();
        match scenario_a2_true_l2_remount_probe(proto_name, fs_name, &connect_fn, dc, seed) {
            Ok(()) => {
                report.passed += 1;
                println!(
                    "  [PASS] {:<42} ({:5.2}s)",
                    "A2. True L2 SSD Hit & Same-Sec Remount",
                    st.elapsed().as_secs_f64()
                );
                let _ = std::io::stdout().flush();
            }
            Err(e) => {
                println!(
                    "  [FAIL] {:<42} ({:5.2}s)\n         -> {e}",
                    "A2. True L2 SSD Hit & Same-Sec Remount",
                    st.elapsed().as_secs_f64()
                );
                let _ = std::io::stdout().flush();
                report
                    .failed
                    .push((String::from("A2. True L2 SSD Hit & Same-Sec Remount"), e));
            }
        }
    }

    let backend = match connect_fn() {
        Ok(b) => Arc::new(b),
        Err(e) => {
            println!("  [FAIL] connect -> {e}");
            report.failed.push((String::from("connect"), e));
            report.elapsed = t_start.elapsed();
            return report;
        }
    };

    let stage_dir = std::env::temp_dir().join(format!(
        "velomount_torture_stage_{}_{}",
        std::process::id(),
        proto_name
    ));
    let _ = fs::remove_dir_all(&stage_dir);
    let oracle_root = std::env::temp_dir().join(format!(
        "velomount_torture_oracle_{}_{}",
        std::process::id(),
        proto_name
    ));
    let _ = fs::remove_dir_all(&oracle_root);

    let hooks = Arc::new(HookRecorder::default());
    let h_err = hooks.clone();
    let h_conf = hooks.clone();

    let vfs_cfg = VeloVfsConfig {
        volume_label: format!("T_{proto_name}"),
        read_only: false,
        metadata_cache: MetadataCacheConfig {
            entry_ttl: Duration::from_secs(1),
            dir_ttl: Duration::from_secs(1),
            shell_negative_ttl: Duration::from_secs(1),
            ..MetadataCacheConfig::default()
        },
        chunk_cache: ChunkCacheConfig {
            chunk_size: CHUNK_SIZE,
            sub_chunk_size: SUB_CHUNK_SIZE,
            max_write_through_bytes: WRITE_THROUGH_CAP,
            max_cache_bytes: 16 * 1024 * 1024,
            read_ahead_chunks: 2,
            prefetch_workers: 2,
            read_permit_timeout: Duration::from_secs(30),
            disk_cache: disk_cache.clone(),
            disk_cache_namespace: format!("torture-{proto_name}"),
        },
        staging: StagingConfig {
            staging_dir: Some(stage_dir.clone()),
            min_free_disk_bytes: 0,
            on_upload_error: Some(Arc::new(move |p, e| {
                eprintln!("    [HOOK:UPLOAD_ERR][{p}] {e}");
                h_err.upload_errors.lock().unwrap().push(format!("{p}: {e}"));
            })),
            on_upload_conflict: Some(Arc::new(move |o, b, r| {
                eprintln!("    [HOOK:CONFLICT] {o} -> {b} ({r})");
                h_conf
                    .upload_conflicts
                    .lock()
                    .unwrap()
                    .push(format!("{o}->{b} ({r})"));
            })),
            ..StagingConfig::default()
        },
        ..VeloVfsConfig::default()
    };

    let vfs = match VeloVfs::new(backend, vfs_cfg) {
        Ok(v) => v,
        Err(e) => {
            let msg = format!("VeloVfs::new failed: {e}");
            println!("  [FAIL] mount_init -> {msg}");
            report.failed.push((String::from("mount_init"), msg));
            report.elapsed = t_start.elapsed();
            return report;
        }
    };
    let mut host = match FileSystemHost::new(
        vfs,
        MountOptions::network(
            "velomount",
            format!("t_{proto_name}_{}", std::process::id()),
        )
            .with_file_system_name(fs_name)
            .with_file_info_timeout_ms(0),
    ) {
        Ok(h) => h,
        Err(e) => {
            let msg = format!("FileSystemHost::new failed: {e}");
            println!("  [FAIL] host_init -> {msg}");
            report.failed.push((String::from("host_init"), msg));
            report.elapsed = t_start.elapsed();
            return report;
        }
    };
    let mp = match host.mount(None) {
        Ok(m) => m,
        Err(e) => {
            let msg = format!("mount failed: {e}");
            println!("  [FAIL] mount -> {msg}");
            report.failed.push((String::from("mount"), msg));
            report.elapsed = t_start.elapsed();
            return report;
        }
    };

    let run_folder_name = format!("torture_{proto_name}_{}", std::process::id());
    let mount_base = PathBuf::from(format!("{mp}\\")).join(&run_folder_name);
    let _ = fs::remove_dir_all(&mount_base);
    if let Err(e) = fs::create_dir(&mount_base) {
        let msg = format!("create root run folder failed: {e}");
        println!("  [FAIL] setup -> {msg}");
        report.failed.push((String::from("setup"), msg));
        host.unmount();
        report.elapsed = t_start.elapsed();
        return report;
    }

    let mut run_step = |step_name: &str, f: &mut dyn FnMut() -> Result<(), String>| -> bool {
        let st = Instant::now();
        match f() {
            Ok(()) => {
                report.passed += 1;
                println!("  [PASS] {step_name:<42} ({:5.2}s)", st.elapsed().as_secs_f64());
                let _ = std::io::stdout().flush();
                true
            }
            Err(e) => {
                println!("  [FAIL] {step_name:<42} ({:5.2}s)\n         -> {e}", st.elapsed().as_secs_f64());
                let _ = std::io::stdout().flush();
                report.failed.push((step_name.to_string(), e));
                !stop_on_fail
            }
        }
    };

    let mut cont = true;
    if cont {
        cont = run_step("A. Same-Second Same-Size & L2 Cache Probe", &mut || {
            scenario_a_same_second_same_size(
                &host,
                disk_cache.as_ref(),
                &hooks,
                &mount_base,
                seed,
            )
        });
    }
    if cont {
        cont = run_step("B. Atomic Save Storm (VSCode + Office)", &mut || {
            scenario_b_atomic_save_storm(&host, disk_cache.as_ref(), &hooks, &mount_base, seed)
        });
    }
    if cont {
        cont = run_step("C. Mid-Upload Chaos (Del/Recreate/Rename)", &mut || {
            scenario_c_mid_upload_chaos(&host, disk_cache.as_ref(), &hooks, &mount_base, seed)
        });
    }
    if cont {
        cont = run_step("D. Special Chars, CJK, Case & Deep Tree", &mut || {
            scenario_d_tree_and_special_chars(
                &host,
                disk_cache.as_ref(),
                &hooks,
                &mount_base,
                seed,
            )
        });
    }
    if cont {
        cont = run_step("E. Partial Mutations & Write-Through Cap", &mut || {
            scenario_e_partial_mutations(&host, disk_cache.as_ref(), &hooks, &mount_base, seed)
        });
    }
    if cont {
        cont = run_step("F. Multi-Thread Storm (Explorer+Defender)", &mut || {
            scenario_f_concurrency_storm(&host, disk_cache.as_ref(), &hooks, &mount_base, seed)
        });
    }

    let fuzz_mount = mount_base.join("sc_g_fuzz");
    let fuzz_remote_rel = format!("/{run_folder_name}/sc_g_fuzz");
    let mut g_ran = false;
    if cont {
        g_ran = true;
        cont = run_step(&format!("G. Seeded Oracle Fuzz ({ops} ops) + Warm L2"), &mut || {
            scenario_g_oracle_fuzz(
                &host,
                disk_cache.as_ref(),
                &hooks,
                &fuzz_mount,
                &oracle_root,
                seed,
                ops,
            )
        });
    }

    // Staging orphan leak check BEFORE unmount
    if cont {
        let _ = run_step("G2. Staging Orphan Leak & Hook Hygiene", &mut || {
            if !host.fs().flush_pending_uploads(Duration::from_secs(30)) {
                return Err(String::from("final flush timed out"));
            }
            let pending = host.fs().pending_upload_count();
            if pending != 0 {
                return Err(format!("pending_upload_count={pending} after flush!"));
            }
            let (err_n, conf_n) = hooks.snapshot_counts();
            if err_n != 0 || conf_n != 0 {
                return Err(format!("unconsumed hooks: errors={err_n}, conflicts={conf_n}"));
            }
            let active_dir = stage_dir.join("active");
            if active_dir.exists() {
                let leftovers: Vec<String> = fs::read_dir(&active_dir)
                    .map(|rd| {
                        rd.flatten()
                            .map(|e| e.file_name().to_string_lossy().to_string())
                            .collect()
                    })
                    .unwrap_or_default();
                if !leftovers.is_empty() {
                    return Err(format!(
                        "LEAKED staging files left in active/ ({}): {leftovers:?}",
                        leftovers.len()
                    ));
                }
            }
            Ok(())
        });
    }

    // Unmount cleanly before Cold Fresh-Backend remote verification
    let _ = host.fs().flush_pending_uploads(Duration::from_secs(15));
    host.unmount();

    // Cold Fresh-Backend verification (zero L1, zero L2 — talks straight to remote server!)
    if g_ran {
        let st = Instant::now();
        let cold_res = (|| -> Result<(), String> {
            let fresh_backend = connect_fn()?;
            let oracle_snap = snapshot_local_tree(&oracle_root)?;
            let cold_snap = snapshot_remote_tree(&fresh_backend, &fuzz_remote_rel)?;
            let cmp = compare_trees("G3/Cold-Remote-FreshBackend", &oracle_snap, &cold_snap);
            remove_remote_tree_best_effort(&fresh_backend, &format!("/{run_folder_name}"));
            cmp
        })();
        match cold_res {
            Ok(()) => {
                report.passed += 1;
                println!(
                    "  [PASS] {:<42} ({:5.2}s)",
                    "G3. Cold Fresh-Backend Remote Audit",
                    st.elapsed().as_secs_f64()
                );
            }
            Err(e) => {
                println!(
                    "  [FAIL] {:<42} ({:5.2}s)\n         -> {e}",
                    "G3. Cold Fresh-Backend Remote Audit",
                    st.elapsed().as_secs_f64()
                );
                report
                    .failed
                    .push((String::from("G3. Cold Fresh-Backend Remote Audit"), e));
            }
        }
    } else if let Ok(fresh_backend) = connect_fn() {
        remove_remote_tree_best_effort(&fresh_backend, &format!("/{run_folder_name}"));
    }

    let _ = fs::remove_dir_all(&stage_dir);
    let _ = fs::remove_dir_all(&oracle_root);

    if let Some(ref dc) = disk_cache {
        let st = dc.stats();
        println!(
            "  [L2-STATS] hits={} misses={} ghost={} admitted={} corrupt={} ssd_read={:.1}MiB ssd_written={:.1}MiB cipher={}",
            st.hits,
            st.misses,
            st.ghost_hits,
            st.admitted_writes,
            st.corrupt_reads,
            st.bytes_read_from_ssd as f64 / (1024.0 * 1024.0),
            st.bytes_written_to_ssd as f64 / (1024.0 * 1024.0),
            st.cipher_name,
        );
    }

    report.elapsed = t_start.elapsed();
    report
}

fn parse_protocols(spec: &str) -> Vec<String> {
    match spec.trim().to_ascii_lowercase().as_str() {
        "core" => vec![
            "sftp",
            "smb",
            "webdav_basic",
            "webdav_digest",
            "webdavs",
            "s3",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        "all" => vec![
            "sftp",
            "smb",
            "webdav_basic",
            "webdav_digest",
            "webdavs",
            "s3",
            "ftp",
            "ftpes",
            "nfs",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        other => other
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect(),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut host_ip = String::from("127.0.0.1");
    let mut proto_spec = String::from("core");
    let mut ops: usize = 120;
    let mut use_disk_cache = true;
    let mut stop_on_fail = false;
    let mut seed: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        ^ 0x5645_4C4F_2027_0101;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--protocols" if i + 1 < args.len() => {
                proto_spec = args[i + 1].clone();
                i += 2;
            }
            "--ops" if i + 1 < args.len() => {
                ops = args[i + 1].parse().unwrap_or(120);
                i += 2;
            }
            "--seed" if i + 1 < args.len() => {
                let raw = args[i + 1].trim();
                seed = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
                    u64::from_str_radix(hex, 16).unwrap_or(seed)
                } else {
                    raw.parse().unwrap_or(seed)
                };
                i += 2;
            }
            "--no-disk-cache" => {
                use_disk_cache = false;
                i += 1;
            }
            "--stop-on-fail" => {
                stop_on_fail = true;
                i += 1;
            }
            arg if !arg.starts_with("--") => {
                host_ip = arg.to_string();
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    let protocols = parse_protocols(&proto_spec);
    let p_webdav_basic = env_port("VELOMOUNT_LAB_PORT_WEBDAV_BASIC", 8081);
    let p_webdav_digest = env_port("VELOMOUNT_LAB_PORT_WEBDAV_DIGEST", 8082);
    let p_webdavs = env_port("VELOMOUNT_LAB_PORT_WEBDAVS", 8443);
    let p_ftp = env_port("VELOMOUNT_LAB_PORT_FTP", 2121);
    let p_ftpes = env_port("VELOMOUNT_LAB_PORT_FTPES", 2122);
    let p_rpcbind = env_port("VELOMOUNT_LAB_PORT_RPCBIND", 111);
    let p_nfs = env_port("VELOMOUNT_LAB_PORT_NFS", 2049);
    let p_nfs_mount = env_port("VELOMOUNT_LAB_PORT_NFS_MOUNT", 12049);
    let p_smb = env_port("VELOMOUNT_LAB_PORT_SMB", 4450);
    let p_sftp = env_port("VELOMOUNT_LAB_PORT_SFTP", 2222);
    let p_s3 = env_port("VELOMOUNT_LAB_PORT_S3", 9000);

    let tofu_file = std::env::temp_dir().join(format!(
        "velomount_torture_tls_tofu_{}.txt",
        std::process::id()
    ));
    let ssh_tofu_file = std::env::temp_dir().join(format!(
        "velomount_torture_ssh_tofu_{}.txt",
        std::process::id()
    ));
    let _ = fs::remove_file(&tofu_file);
    let _ = fs::remove_file(&ssh_tofu_file);
    let tofu_policy = TlsCertPolicy::TrustOnFirstUse {
        path: tofu_file.clone(),
    };

    // Open shared global L2 SSD Block Cache (Performance preset + Auto AEAD encryption)
    let l2_dir = std::env::temp_dir().join(format!(
        "velomount_torture_l2_cache_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&l2_dir);
    let disk_cache = if use_disk_cache {
        let key = DiskCacheMasterKey::generate_random().expect("CSPRNG master key");
        let l2_cfg = DiskCacheConfig {
            cache_dir: l2_dir.clone(),
            max_bytes: 64 * 1024 * 1024, // 64 MiB bounded pool so S3-FIFO eviction activates!
            full_block_size: CHUNK_SIZE,
            sub_block_size: SUB_CHUNK_SIZE,
            sub_zone_percent: 20,
            preset: DiskCachePreset::Performance,
            cipher_mode: DiskCacheCipherMode::Auto,
            master_key: Some(key),
            min_free_space_ratio: 0.0,
            min_free_space_bytes: 0,
            slab_max_bytes: 32 * 1024 * 1024,
            ..DiskCacheConfig::default()
        };
        Some(DiskBlockCache::open_resilient(l2_cfg).expect("open DiskBlockCache"))
    } else {
        None
    };

    println!("===============================================================================");
    println!(" VeloMount Harsh Real-World Torture & Chaos Suite");
    println!(" Target    : {host_ip}");
    println!(" Protocols : {}", protocols.join(", "));
    println!(" L2 SSD    : {}", if disk_cache.is_some() { "ENABLED (64 MiB S3-FIFO + AEAD)" } else { "DISABLED" });
    println!(" Fuzz Ops  : {ops} per protocol");
    println!(" Seed      : 0x{seed:016X} (pass `--seed 0x{seed:016X}` to reproduce identically)");
    println!("===============================================================================");

    let mut reports: Vec<ProtocolReport> = Vec::new();
    let mut lock_probe_failed: Option<String> = None;

    for (idx, proto) in protocols.iter().enumerate() {
        let pseed = seed.wrapping_add((idx as u64 + 1) * 0x1000_0000_0001);
        let rep = match proto.as_str() {
            "sftp" => {
                let sftp_root = std::env::var("VELOMOUNT_LAB_SFTP_ROOT")
                    .unwrap_or_else(|_| String::from("/sftp"));
                let host_c = host_ip.clone();
                let ssh_tofu_c = ssh_tofu_file.clone();
                run_protocol_torture(
                    "sftp",
                    "VeloSFTP",
                    move || {
                        let cfg = SftpConfig::new(
                            &host_c,
                            p_sftp,
                            "velouser",
                            SftpAuth::Password(SecretString::new("velopass123!")),
                            HostKeyPolicy::TrustOnFirstUse {
                                path: ssh_tofu_c.clone(),
                            },
                        )
                        .with_remote_root(sftp_root.clone());
                        SftpBackend::connect(cfg).map_err(|e| e.to_string())
                    },
                    disk_cache.clone(),
                    pseed,
                    ops,
                    stop_on_fail,
                )
            }
            "smb" => {
                let host_c = host_ip.clone();
                run_protocol_torture(
                    "smb",
                    "VeloSMB",
                    move || {
                        let cfg = SmbConfig::new(
                            &host_c,
                            p_smb,
                            "veloshare",
                            "velouser",
                            "velopass123!",
                        );
                        SmbBackend::connect(cfg).map_err(|e| e.to_string())
                    },
                    disk_cache.clone(),
                    pseed,
                    ops,
                    stop_on_fail,
                )
            }
            "webdav_basic" => {
                let ep = format!("http://{host_ip}:{p_webdav_basic}");
                let ep_c = ep.clone();
                let rep = run_protocol_torture(
                    "webdav_basic",
                    "VeloDAV",
                    move || {
                        let cfg = CloudConfig::new(CloudProvider::WebDav {
                            endpoint: ep_c.clone(),
                            username: Some(String::from("velouser")),
                            password: Some(SecretString::new("velopass123!")),
                            token: None,
                            disable_depth_infinity: true,
                        });
                        CloudBackend::connect(cfg).map_err(|e| e.to_string())
                    },
                    disk_cache.clone(),
                    pseed,
                    ops,
                    stop_on_fail,
                );
                // Scenario H: RFC 4918 WebDAV Class 2 Lock Atomic Save probe
                let lock_cfg = CloudConfig::new(CloudProvider::WebDav {
                    endpoint: ep,
                    username: Some(String::from("velouser")),
                    password: Some(SecretString::new("velopass123!")),
                    token: None,
                    disable_depth_infinity: true,
                });
                let st_h = Instant::now();
                match CloudBackend::connect(lock_cfg)
                    .map_err(|e| e.to_string())
                    .and_then(|b| {
                        scenario_h_webdav_lock_probe(
                            "webdav_basic",
                            Arc::new(b),
                            disk_cache.clone(),
                            pseed,
                        )
                    }) {
                    Ok(()) => println!(
                        "  [PASS] {:<42} ({:5.2}s)",
                        "H. WebDAV RFC4918 FileLock Atomic Save",
                        st_h.elapsed().as_secs_f64()
                    ),
                    Err(e) => {
                        println!(
                            "  [FAIL] {:<42} ({:5.2}s)\n         -> {e}",
                            "H. WebDAV RFC4918 FileLock Atomic Save",
                            st_h.elapsed().as_secs_f64()
                        );
                        lock_probe_failed = Some(e);
                    }
                }
                rep
            }
            "webdav_digest" => {
                let ep = format!("http://{host_ip}:{p_webdav_digest}");
                run_protocol_torture(
                    "webdav_digest",
                    "VeloDAV",
                    move || {
                        let cfg = CloudConfig::new(CloudProvider::WebDav {
                            endpoint: ep.clone(),
                            username: Some(String::from("velouser")),
                            password: Some(SecretString::new("velopass123!")),
                            token: None,
                            disable_depth_infinity: true,
                        });
                        CloudBackend::connect(cfg).map_err(|e| e.to_string())
                    },
                    disk_cache.clone(),
                    pseed,
                    ops,
                    stop_on_fail,
                )
            }
            "webdavs" => {
                let ep = format!("https://{host_ip}:{p_webdavs}");
                let pol = tofu_policy.clone();
                run_protocol_torture(
                    "webdavs",
                    "VeloDAVS",
                    move || {
                        let cfg = CloudConfig::new(CloudProvider::WebDav {
                            endpoint: ep.clone(),
                            username: Some(String::from("velouser")),
                            password: Some(SecretString::new("velopass123!")),
                            token: None,
                            disable_depth_infinity: true,
                        })
                        .with_tls_policy(pol.clone());
                        CloudBackend::connect(cfg).map_err(|e| e.to_string())
                    },
                    disk_cache.clone(),
                    pseed,
                    ops,
                    stop_on_fail,
                )
            }
            "s3" => {
                let ep = format!("http://{host_ip}:{p_s3}");
                run_protocol_torture(
                    "s3",
                    "VeloS3",
                    move || {
                        let cfg = CloudConfig::new(CloudProvider::S3 {
                            endpoint: Some(ep.clone()),
                            bucket: String::from("bench"),
                            region: String::from("us-east-1"),
                            access_key_id: Some(String::from("velouser")),
                            secret_access_key: Some(SecretString::new("velopass123!")),
                            virtual_host_style: false,
                        });
                        CloudBackend::connect(cfg).map_err(|e| e.to_string())
                    },
                    disk_cache.clone(),
                    pseed,
                    ops,
                    stop_on_fail,
                )
            }
            "ftp" => {
                let host_c = host_ip.clone();
                run_protocol_torture(
                    "ftp",
                    "VeloFTP",
                    move || {
                        let cfg = FtpConfig::new(&host_c, p_ftp, "velouser", "velopass123!")
                            .with_security(FtpSecurityMode::Plain, TlsCertPolicy::SystemRoots);
                        FtpBackend::connect(cfg).map_err(|e| e.to_string())
                    },
                    disk_cache.clone(),
                    pseed,
                    ops.min(50), // Respect SSH-tunneled passive port TIME_WAIT pool
                    stop_on_fail,
                )
            }
            "ftpes" => {
                let host_c = host_ip.clone();
                let pol = tofu_policy.clone();
                run_protocol_torture(
                    "ftpes",
                    "VeloFTPS",
                    move || {
                        let cfg = FtpConfig::new(&host_c, p_ftpes, "velouser", "velopass123!")
                            .with_security(FtpSecurityMode::ExplicitTls, pol.clone());
                        FtpBackend::connect(cfg).map_err(|e| e.to_string())
                    },
                    disk_cache.clone(),
                    pseed,
                    ops.min(50),
                    stop_on_fail,
                )
            }
            "nfs" => {
                let host_c = host_ip.clone();
                run_protocol_torture(
                    "nfs",
                    "VeloNFS",
                    move || {
                        let mut cfg = NfsConfig::new(&host_c, "/lab/nfs").with_uid_gid(1000, 1000);
                        if p_rpcbind != 111 || p_nfs != 2049 {
                            cfg = cfg.with_ports(p_nfs, Some(p_nfs_mount));
                        }
                        NfsBackend::connect(cfg).map_err(|e| e.to_string())
                    },
                    disk_cache.clone(),
                    pseed,
                    ops,
                    stop_on_fail,
                )
            }
            unknown => {
                eprintln!("[WARN] Unknown protocol '{unknown}', skipping.");
                continue;
            }
        };
        reports.push(rep);
    }

    if let Some(dc) = disk_cache {
        dc.shutdown();
    }
    let _ = fs::remove_dir_all(&l2_dir);
    let _ = fs::remove_file(&tofu_file);
    let _ = fs::remove_file(&ssh_tofu_file);

    println!("\n===============================================================================");
    println!(" TORTURE SUITE FINAL SUMMARY (seed = 0x{seed:016X})");
    println!("===============================================================================");
    let mut total_pass = 0usize;
    let mut total_fail = 0usize;
    for r in &reports {
        total_pass += r.passed;
        total_fail += r.failed.len();
        let status = if r.failed.is_empty() { "PASS" } else { "FAIL" };
        println!(
            "  [{status}] {:<14} | passed={:<2} failed={:<2} | {:6.1}s",
            r.name,
            r.passed,
            r.failed.len(),
            r.elapsed.as_secs_f64()
        );
        for (sc, err) in &r.failed {
            println!("         - {sc}: {err}");
        }
    }
    if let Some(err) = lock_probe_failed {
        total_fail += 1;
        println!("  [FAIL] webdav_lock    | {err}");
    }
    println!(
        "-------------------------------------------------------------------------------"
    );
    println!(" TOTAL: {total_pass} passed, {total_fail} failed");
    println!("===============================================================================");
    if total_fail > 0 {
        std::process::exit(1);
    }
}
