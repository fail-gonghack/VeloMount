// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Multi-volume SFTP `statvfs@openssh.com` discovery, `fsid` / ZFS-pool deduplication,
//! and per-path pre-allocation free-space resolution.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::backend::{BackendSpace, VolumeSpaceEntry, VolumeSpaceReport};

/// Cache TTL for aggregated `statvfs@openssh.com` volume space queries.
pub(crate) const SPACE_CACHE_TTL: Duration = Duration::from_secs(30);
/// Cache TTL for per-directory pre-write `statvfs` checks.
pub(crate) const DIR_SPACE_CACHE_TTL: Duration = Duration::from_secs(10);
/// Hard cap on Depth-1 immediate child directories probed during initial discovery.
pub(crate) const MAX_DEPTH1_DIRS: usize = 24;
/// Hard cap on total `statvfs` probes during a single initial discovery pass.
pub(crate) const MAX_DISCOVERY_PROBES: usize = 32;
/// Hard cap on Depth-2 children probed inside an OS-hosted mount container (e.g. `/mnt`, `/share`).
pub(crate) const MAX_DEPTH2_PER_CONTAINER: usize = 12;
/// Maximum number of user-browsed deep directories retained for lazy sub-mount discovery.
pub(crate) const MAX_OBSERVED_DEEP_DIRS: usize = 8;
/// Root partitions at or below 32 GiB are treated as OS/chroot root filesystems when larger
/// distinct child storage volumes exist underneath.
const SMALL_ROOT_THRESHOLD_BYTES: u64 = 32 * 1024 * 1024 * 1024;
/// Minimum allocation size (`16 MiB`) that triggers a live per-path `statvfs` check when no
/// cached volume prefix covers the target directory.
pub(crate) const PRECHECK_UNMATCHED_MIN_BYTES: u64 = 16 * 1024 * 1024;
/// Headroom buffer (`64 MiB`) below cached free space within which we perform a live `statvfs`
/// verification before approving or rejecting a write.
pub(crate) const PRECHECK_HEADROOM_BYTES: u64 = 64 * 1024 * 1024;
/// POSIX / OpenSSH `SSH_FXE_STATVFS_ST_RDONLY` flag bit.
pub(crate) const STATVFS_FLAG_RDONLY: u64 = 0x1;
/// Maximum concurrent-write jitter (`4 MiB`) tolerated between two pipelined `statvfs` probes
/// in the same 1-RTT batch when identifying shared backing volumes without matching `fs_id`.
const SHARED_VOL_FREE_JITTER_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum concurrent inode allocation jitter tolerated in the same 1-RTT probe batch.
const SHARED_VOL_INODE_JITTER: u64 = 32;
/// Minimum total size (`64 MiB`) eligible for non-`fs_id` shared-volume geometry fingerprinting.
const MIN_FINGERPRINT_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Minimum used bytes (`256 MiB`) required on dynamic-inode filesystems (Btrfs/FAT/exFAT where
/// `files == 0`) before non-`fs_id` fingerprinting activates, guarding against merging brand-new
/// empty identical-model drives.
const MIN_NONEMPTY_DYNAMIC_USED_BYTES: u64 = 256 * 1024 * 1024;
/// Minimum used inodes on fixed-inode filesystems (ext4/XFS where `files > 0`) before non-`fs_id`
/// fingerprinting activates without exceeding empty ext4 inode-table metadata overhead.
const MIN_NONEMPTY_USED_INODES: u64 = 64;

/// OS/pseudo-filesystem directories skipped when discovering storage volumes under `"/"`.
const OS_ROOT_SKIP_DIRS: &[&str] = &[
    "bin",
    "boot",
    "cdrom",
    "dev",
    "etc",
    "initrd",
    "lib",
    "lib32",
    "lib64",
    "libx32",
    "lost+found",
    "opt",
    "proc",
    "root",
    "run",
    "sbin",
    "snap",
    "sys",
    "tmp",
    "usr",
    "var",
];

/// Well-known top-level mount containers that frequently host Depth-2 storage mounts on Linux/NAS
/// (only expanded when the container itself resides on the OS root filesystem, never on HDD pools).
const MOUNT_CONTAINER_NAMES: &[&str] = &[
    "disks",
    "export",
    "exports",
    "media",
    "mnt",
    "share",
    "srv",
    "storage",
    "volumes",
];

/// Returns `true` if `name` should be skipped during sub-mount volume discovery.
pub(crate) fn is_skippable_discovery_dir(name: &str, base_root_is_slash: bool) -> bool {
    if name.is_empty()
        || name.starts_with('.')
        || name.starts_with('@')
        || name.starts_with('#')
    {
        return true;
    }
    if base_root_is_slash {
        let lower = name.to_ascii_lowercase();
        return OS_ROOT_SKIP_DIRS.contains(&lower.as_str());
    }
    false
}

/// Returns `true` if `name` is a conventional OS-level mount container (e.g. `mnt`, `share`, `srv`).
pub(crate) fn is_mount_container_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    MOUNT_CONTAINER_NAMES.contains(&lower.as_str())
}

/// Normalized result of a single `statvfs@openssh.com` RPC, preserving all live block/inode
/// counters for accurate 3-tier physical-volume deduplication (including Btrfs subvolumes and
/// eCryptfs encrypted shared folders whose `fs_id` differs per share).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StatvfsSample {
    /// VFS-relative path (e.g. `"/"`, `"/Media"`, `"/mnt/hdd1"`).
    pub vfs_path: String,
    /// Full jailed remote path sent to the SFTP server.
    pub remote_path: String,
    pub fsid: u64,
    pub fragment_size: u64,
    pub total_bytes: u64,
    /// Total free bytes including root-reserved blocks (`blocks_free * fragment_size`).
    pub free_total_bytes: u64,
    /// Available free bytes for unprivileged users (`blocks_avail * fragment_size`).
    pub free_bytes: u64,
    pub files: u64,
    pub files_free: u64,
    pub files_avail: u64,
    pub read_only: bool,
}

impl StatvfsSample {
    pub(crate) fn from_statvfs(
        vfs_path: String,
        remote_path: String,
        vfs: &russh_sftp::extensions::Statvfs,
    ) -> Option<Self> {
        let unit = if vfs.fragment_size > 0 {
            vfs.fragment_size
        } else {
            vfs.block_size.max(512)
        };
        let total_bytes = vfs.blocks.saturating_mul(unit);
        if total_bytes == 0 {
            return None;
        }
        let free_bytes = vfs.blocks_avail.saturating_mul(unit).min(total_bytes);
        let raw_free_blocks = if vfs.blocks_free > 0 || vfs.blocks_avail == 0 {
            vfs.blocks_free
        } else {
            vfs.blocks_avail
        };
        let free_total_bytes = raw_free_blocks
            .saturating_mul(unit)
            .clamp(free_bytes, total_bytes);
        let files_free = if vfs.inodes > 0 && vfs.inodes_free == 0 && vfs.inodes_avail > 0 {
            vfs.inodes_avail
        } else {
            vfs.inodes_free
        };
        let files_avail = if vfs.inodes > 0 && vfs.inodes_avail == 0 && files_free > 0 {
            files_free
        } else {
            vfs.inodes_avail
        };
        Some(Self {
            vfs_path,
            remote_path,
            fsid: vfs.fs_id,
            fragment_size: unit,
            total_bytes,
            free_total_bytes,
            free_bytes,
            files: vfs.inodes,
            files_free,
            files_avail,
            read_only: (vfs.flags & STATVFS_FLAG_RDONLY) != 0,
        })
    }

    pub(crate) fn space(&self) -> BackendSpace {
        BackendSpace {
            total_bytes: self.total_bytes,
            free_bytes: self.free_bytes,
        }
    }

    fn geom(&self) -> VolumeGeom {
        VolumeGeom {
            fsid: self.fsid,
            total_bytes: self.total_bytes,
            free_total_bytes: self.free_total_bytes,
            free_bytes: self.free_bytes,
            files: self.files,
            files_free: self.files_free,
            files_avail: self.files_avail,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct VolumeGeom {
    fsid: u64,
    total_bytes: u64,
    free_total_bytes: u64,
    free_bytes: u64,
    files: u64,
    files_free: u64,
    files_avail: u64,
}

impl VolumeGeom {
    /// Returns `true` when this volume carries real data beyond initial empty-filesystem metadata,
    /// protecting freshly formatted identical-model HDDs from false merging when `fs_id` differs.
    fn is_populated(self) -> bool {
        let used_bytes = self
            .total_bytes
            .saturating_sub(self.free_total_bytes.min(self.total_bytes));
        if self.files > 0 {
            let used_inodes = self.files.saturating_sub(self.files_free.min(self.files));
            // Either >64 files/directories exist OR real data exceeds empty ext4's ~1.6% inode-table overhead
            used_inodes > MIN_NONEMPTY_USED_INODES
                || (used_bytes >= MIN_NONEMPTY_DYNAMIC_USED_BYTES
                    && used_bytes.saturating_mul(50) > self.total_bytes)
        } else {
            // Dynamic-inode filesystems (Btrfs / FAT / exFAT): empty chunk metadata is < 128 MiB
            used_bytes >= MIN_NONEMPTY_DYNAMIC_USED_BYTES
        }
    }
}

/// 2-tier same-backing-volume detector (`fs_id` match + live raw `statvfs` geometry fingerprint):
/// - Tier 1: matching non-zero `fs_id` (authoritative POSIX/kernel match).
/// - Tier 2: exact `total_bytes` & `files` plus live `free_bytes`, `free_total_bytes`, and
///   `files_free`/`files_avail` matching within the 1-RTT concurrent-write jitter window
///   (catching Synology Btrfs subvolumes, eCryptfs encrypted shared folders, bind/FUSE shares,
///   and `fs_id == 0` servers while shielding brand-new empty or 100%-full identical drives).
fn same_volume_geom(a: VolumeGeom, b: VolumeGeom) -> bool {
    if a.fsid != 0 && b.fsid != 0 && a.fsid == b.fsid {
        return true;
    }

    if a.total_bytes < MIN_FINGERPRINT_TOTAL_BYTES
        || a.total_bytes != b.total_bytes
        || a.files != b.files
    {
        return false;
    }

    // Never merge two independently 100%-full drives via heuristic when `fs_id` does not match
    if a.free_bytes == 0 || b.free_bytes == 0 {
        return false;
    }

    if a.free_bytes.abs_diff(b.free_bytes) > SHARED_VOL_FREE_JITTER_BYTES
        || a.free_total_bytes.abs_diff(b.free_total_bytes) > SHARED_VOL_FREE_JITTER_BYTES
    {
        return false;
    }

    if a.files > 0
        && (a.files_free.abs_diff(b.files_free) > SHARED_VOL_INODE_JITTER
            || a.files_avail.abs_diff(b.files_avail) > SHARED_VOL_INODE_JITTER)
    {
        return false;
    }

    // When both report distinct non-zero `fs_id`, require real data usage so two brand-new
    // freshly formatted identical-model drives (0 user files) stay separate.
    if a.fsid != 0 && b.fsid != 0 {
        return a.is_populated() && b.is_populated();
    }

    true
}

/// Returns `true` if two `statvfs` samples from the same probe batch belong to the same
/// underlying physical filesystem (via `fs_id` or live block/inode geometry fingerprint).
pub(crate) fn same_filesystem(a: &StatvfsSample, b: &StatvfsSample) -> bool {
    same_volume_geom(a.geom(), b.geom())
}

/// Deduplicated physical volume tracked in `SpaceState`.
#[derive(Clone, Debug)]
pub(crate) struct CachedVolumeSlot {
    pub fsid: u64,
    /// Representative remote path queried on fast 30s refreshes (1 probe per volume).
    pub probe_remote_path: String,
    /// Additional ZFS dataset remote paths when multiple datasets on one ZFS pool were merged.
    pub zfs_member_paths: Vec<(String, String)>, // (vfs_path, remote_path)
    /// VFS-relative path(s) mapped onto this physical volume (sorted).
    pub vfs_paths: Vec<String>,
    pub total_bytes: u64,
    pub free_total_bytes: u64,
    pub free_bytes: u64,
    pub fragment_size: u64,
    pub files: u64,
    pub files_free: u64,
    pub files_avail: u64,
    pub read_only: bool,
    pub is_root_slot: bool,
    pub updated_at: Instant,
}

impl CachedVolumeSlot {
    fn from_sample(sample: StatvfsSample, is_root_slot: bool, now: Instant) -> Self {
        Self {
            fsid: sample.fsid,
            probe_remote_path: sample.remote_path,
            zfs_member_paths: Vec::new(),
            vfs_paths: vec![sample.vfs_path],
            total_bytes: sample.total_bytes,
            free_total_bytes: sample.free_total_bytes,
            free_bytes: sample.free_bytes,
            fragment_size: sample.fragment_size,
            files: sample.files,
            files_free: sample.files_free,
            files_avail: sample.files_avail,
            read_only: sample.read_only,
            is_root_slot,
            updated_at: now,
        }
    }

    fn geom(&self) -> VolumeGeom {
        VolumeGeom {
            fsid: self.fsid,
            total_bytes: self.total_bytes,
            free_total_bytes: self.free_total_bytes,
            free_bytes: self.free_bytes,
            files: self.files,
            files_free: self.files_free,
            files_avail: self.files_avail,
        }
    }

    pub(crate) fn matches_sample_fs(&self, sample: &StatvfsSample) -> bool {
        same_volume_geom(self.geom(), sample.geom())
    }

    pub(crate) fn update_from_sample(&mut self, sample: &StatvfsSample, now: Instant) {
        self.total_bytes = sample.total_bytes;
        self.free_total_bytes = sample.free_total_bytes;
        self.free_bytes = sample.free_bytes;
        self.files = sample.files;
        self.files_free = sample.files_free;
        self.files_avail = sample.files_avail;
        self.updated_at = now;
    }

    /// Detects sibling OpenZFS datasets sharing a single physical pool:
    /// different `fsid`, matching `fragment_size`, ZFS-characteristic block/inode geometry
    /// (`fragment_size >= 16 KiB` or billion-scale dynamic `inodes`), and `free_bytes` (`pool_avail`)
    /// matching within `4 MiB` in the same probe batch (preventing false merging of independent
    /// ext4/Btrfs/XFS RAID volumes even when their free space happens to be similar).
    fn is_zfs_pool_sibling(&self, other: &CachedVolumeSlot) -> bool {
        if self.is_root_slot || other.is_root_slot {
            return false;
        }
        if self.fragment_size != other.fragment_size {
            return false;
        }
        let zfs_geometry = self.fragment_size >= 16_384
            || (self.files >= 1_000_000_000 && other.files >= 1_000_000_000);
        if !zfs_geometry {
            return false;
        }
        const MIN_ZFS_FREE: u64 = 64 * 1024 * 1024;
        if self.free_bytes < MIN_ZFS_FREE || other.free_bytes < MIN_ZFS_FREE {
            return false;
        }
        const ZFS_FREE_TOLERANCE: u64 = 4 * 1024 * 1024; // 4 MiB in same probe batch
        self.free_bytes.abs_diff(other.free_bytes) <= ZFS_FREE_TOLERANCE
    }

    fn merge_zfs_sibling(&mut self, other: CachedVolumeSlot) {
        if self.zfs_member_paths.is_empty() {
            if let Some(first_vfs) = self.vfs_paths.first() {
                self.zfs_member_paths
                    .push((first_vfs.clone(), self.probe_remote_path.clone()));
            }
        }
        if other.zfs_member_paths.is_empty() {
            if let Some(first_vfs) = other.vfs_paths.first() {
                self.zfs_member_paths
                    .push((first_vfs.clone(), other.probe_remote_path));
            }
        } else {
            for pair in other.zfs_member_paths {
                if !self.zfs_member_paths.iter().any(|(_, r)| r == &pair.1) {
                    self.zfs_member_paths.push(pair);
                }
            }
        }

        let used_a = self.total_bytes.saturating_sub(self.free_bytes);
        let used_b = other.total_bytes.saturating_sub(other.free_bytes);
        let shared_free = self.free_bytes.min(other.free_bytes);
        self.total_bytes = used_a
            .saturating_add(used_b)
            .saturating_add(shared_free);
        self.free_bytes = shared_free;
        self.read_only = self.read_only && other.read_only;

        for p in other.vfs_paths {
            if !self.vfs_paths.contains(&p) {
                self.vfs_paths.push(p);
            }
        }
    }
}

/// Aggregates `root_sample` and discovered `child_samples` into a deduplicated `VolumeSpaceReport`
/// and cached volume slot list suitable for fast subsequent refreshes and pre-write space checks.
pub(crate) fn aggregate_statvfs_samples(
    base_root_is_slash: bool,
    root_sample: StatvfsSample,
    child_samples: Vec<StatvfsSample>,
    now: Instant,
) -> (VolumeSpaceReport, Vec<CachedVolumeSlot>) {
    let mut root_slot = CachedVolumeSlot::from_sample(root_sample.clone(), true, now);
    let mut child_groups: Vec<CachedVolumeSlot> = Vec::new();

    for sample in child_samples {
        if sample.total_bytes == 0 {
            continue;
        }
        if root_slot.matches_sample_fs(&sample) {
            if !root_slot.vfs_paths.contains(&sample.vfs_path) {
                root_slot.vfs_paths.push(sample.vfs_path);
            }
            continue;
        }
        if let Some(existing) = child_groups
            .iter_mut()
            .find(|g| g.matches_sample_fs(&sample))
        {
            if !existing.vfs_paths.contains(&sample.vfs_path) {
                existing.vfs_paths.push(sample.vfs_path);
            }
            // Prefer the unquoted/writable representative path for future fast refreshes
            let prefer_sample = sample.total_bytes > existing.total_bytes
                || (existing.read_only && !sample.read_only);
            if prefer_sample {
                existing.probe_remote_path = sample.remote_path;
                existing.total_bytes = sample.total_bytes;
                existing.free_total_bytes = sample.free_total_bytes;
                existing.free_bytes = sample.free_bytes;
                existing.files = sample.files;
                existing.files_free = sample.files_free;
                existing.files_avail = sample.files_avail;
            } else {
                existing.total_bytes = existing.total_bytes.max(sample.total_bytes);
                existing.free_total_bytes = existing
                    .free_total_bytes
                    .max(sample.free_total_bytes)
                    .min(existing.total_bytes);
                existing.free_bytes = existing
                    .free_bytes
                    .max(sample.free_bytes)
                    .min(existing.total_bytes);
            }
            existing.read_only = existing.read_only && sample.read_only;
        } else {
            child_groups.push(CachedVolumeSlot::from_sample(sample, false, now));
        }
    }

    // Stage 2: Merge OpenZFS sibling datasets sharing the same physical storage pool
    // so `free_bytes` (`pool_avail`) is never double-counted.
    let mut deduped_children: Vec<CachedVolumeSlot> = Vec::with_capacity(child_groups.len());
    for group in child_groups {
        if let Some(pool) = deduped_children
            .iter_mut()
            .find(|existing| existing.is_zfs_pool_sibling(&group))
        {
            pool.merge_zfs_sibling(group);
        } else {
            deduped_children.push(group);
        }
    }

    // Stage 3: Exclude read-only pseudo/ISO sub-mounts whenever writable child volumes exist.
    let any_writable_child = deduped_children.iter().any(|g| !g.read_only);
    if any_writable_child {
        deduped_children.retain(|g| !g.read_only);
    }

    // Stage 4: Exclude small OS/chroot root partitions (e.g. Synology `/dev/md0` 7.81 GiB or
    // QNAP/Linux tmpfs root) when larger distinct data volumes exist underneath.
    let child_total_sum: u64 = deduped_children
        .iter()
        .fold(0u64, |acc, g| acc.saturating_add(g.total_bytes));

    let include_root = if deduped_children.is_empty() {
        true
    } else if root_slot.total_bytes == 0 || (root_slot.read_only && any_writable_child) {
        false
    } else if base_root_is_slash {
        !(root_slot.total_bytes <= SMALL_ROOT_THRESHOLD_BYTES
            || root_slot.total_bytes.saturating_mul(20) < child_total_sum)
    } else {
        !(root_slot.total_bytes <= SMALL_ROOT_THRESHOLD_BYTES
            && root_slot.total_bytes.saturating_mul(10) < child_total_sum)
    };

    let mut final_slots = Vec::with_capacity(deduped_children.len() + usize::from(include_root));
    if include_root {
        // Keep `"/"` concise as the sole label when no separate child mounts exist; if child
        // volumes also exist, keep `"/"` first so UI clearly identifies the root volume.
        root_slot.vfs_paths.truncate(1);
        final_slots.push(root_slot);
    }
    for mut g in deduped_children {
        g.vfs_paths.sort();
        g.vfs_paths.dedup();
        final_slots.push(g);
    }

    final_slots.sort_by(|a, b| {
        let ka = a.vfs_paths.first().map(String::as_str).unwrap_or("");
        let kb = b.vfs_paths.first().map(String::as_str).unwrap_or("");
        ka.cmp(kb)
    });

    let mut total_sum = 0u64;
    let mut free_sum = 0u64;
    let mut report_entries = Vec::with_capacity(final_slots.len());
    for slot in &final_slots {
        total_sum = total_sum.saturating_add(slot.total_bytes);
        free_sum = free_sum.saturating_add(slot.free_bytes);
        report_entries.push(VolumeSpaceEntry {
            paths: slot.vfs_paths.clone(),
            total_bytes: slot.total_bytes,
            free_bytes: slot.free_bytes.min(slot.total_bytes),
        });
    }

    let summary = BackendSpace {
        total_bytes: total_sum,
        free_bytes: free_sum.min(total_sum),
    };
    (
        VolumeSpaceReport {
            summary,
            volumes: report_entries,
        },
        final_slots,
    )
}

/// Parent directory of a normalized VFS-relative path (`"/Media/a/b.mkv"` -> `"/Media/a"`,
/// `"/file.bin"` -> `"/"`).
pub(crate) fn vfs_parent_dir(rel_path: &str) -> &str {
    let trimmed = rel_path.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return "/";
    }
    match trimmed.rfind('/') {
        Some(0) | None => "/",
        Some(idx) => &trimmed[..idx],
    }
}

/// Returns `true` if `path` equals `prefix` or is a descendant directory/file under `prefix`.
pub(crate) fn vfs_path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    if path == prefix {
        return true;
    }
    path.len() > prefix.len()
        && path.starts_with(prefix)
        && path.as_bytes()[prefix.len()] == b'/'
}

/// Depth of a VFS-relative path (`"/"` -> 0, `"/Media"` -> 1, `"/mnt/hdd1"` -> 2).
pub(crate) fn vfs_path_depth(path: &str) -> usize {
    path.split('/').filter(|s| !s.is_empty()).count()
}

/// Mutable volume discovery & pre-write free-space cache owned by `DualPlaneTransport`.
#[derive(Default)]
pub(crate) struct SpaceState {
    pub discovered: bool,
    pub cached_report: Option<(Instant, VolumeSpaceReport)>,
    pub root_space: Option<(Instant, BackendSpace)>,
    pub volumes: Vec<CachedVolumeSlot>,
    pub dir_space_cache: HashMap<String, (Instant, BackendSpace)>,
    pub observed_deep_dirs: VecDeque<String>,
}

impl SpaceState {
    pub(crate) fn invalidate_all(&mut self) {
        self.discovered = false;
        self.cached_report = None;
        self.root_space = None;
        self.volumes.clear();
        self.dir_space_cache.clear();
        self.observed_deep_dirs.clear();
    }

    /// Records a user-navigated directory of depth >= 2 if not already covered by a discovered
    /// non-root volume prefix so future refreshes automatically detect deeply nested sub-mounts.
    pub(crate) fn observe_browsed_dir(&mut self, vfs_dir: &str) {
        if vfs_path_depth(vfs_dir) < 2 {
            return;
        }
        let already_under_child_vol = self.volumes.iter().any(|v| {
            !v.is_root_slot
                && v.vfs_paths
                    .iter()
                    .any(|p| vfs_path_matches_prefix(vfs_dir, p))
        });
        if already_under_child_vol {
            return;
        }
        if self.observed_deep_dirs.iter().any(|d| d == vfs_dir) {
            return;
        }
        if self.observed_deep_dirs.len() >= MAX_OBSERVED_DEEP_DIRS {
            self.observed_deep_dirs.pop_front();
        }
        self.observed_deep_dirs.push_back(vfs_dir.to_string());
    }

    /// Looks up the most specific cached `BackendSpace` for `parent_dir` purely in RAM (0 RPCs).
    pub(crate) fn lookup_cached_space_for_dir(
        &self,
        parent_dir: &str,
        now: Instant,
    ) -> Option<BackendSpace> {
        let mut best_len = 0usize;
        let mut best_space: Option<BackendSpace> = None;

        for (dir, (ts, sp)) in &self.dir_space_cache {
            if now.duration_since(*ts) < DIR_SPACE_CACHE_TTL
                && vfs_path_matches_prefix(parent_dir, dir)
                && dir.len() >= best_len
            {
                best_len = dir.len();
                best_space = Some(*sp);
            }
        }

        for slot in &self.volumes {
            if now.duration_since(slot.updated_at) >= SPACE_CACHE_TTL {
                continue;
            }
            for p in &slot.vfs_paths {
                if vfs_path_matches_prefix(parent_dir, p) && p.len() >= best_len {
                    best_len = p.len();
                    best_space = Some(BackendSpace {
                        total_bytes: slot.total_bytes,
                        free_bytes: slot.free_bytes,
                    });
                }
            }
        }

        if best_space.is_none() && parent_dir == "/" {
            if let Some((ts, sp)) = self.root_space {
                if now.duration_since(ts) < SPACE_CACHE_TTL {
                    return Some(sp);
                }
            }
        }
        best_space
    }

    /// Collects the deduplicated list of `(vfs_path, remote_path)` probes required for a fast
    /// steady-state refresh (typically 1 probe per discovered volume).
    pub(crate) fn fast_refresh_targets(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for slot in &self.volumes {
            if !slot.zfs_member_paths.is_empty() {
                for (vp, rp) in &slot.zfs_member_paths {
                    if !out.iter().any(|(_, r)| r == rp) {
                        out.push((vp.clone(), rp.clone()));
                    }
                }
            } else if let Some(first_vfs) = slot.vfs_paths.first() {
                if !out.iter().any(|(_, r)| r == &slot.probe_remote_path) {
                    out.push((first_vfs.clone(), slot.probe_remote_path.clone()));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;
    const TIB: u64 = 1024 * GIB;

    fn mk_sample(
        vfs_path: &str,
        fsid: u64,
        frag: u64,
        total_bytes: u64,
        free_bytes: u64,
        files: u64,
        read_only: bool,
    ) -> StatvfsSample {
        let files_free = if files > 0 && free_bytes < total_bytes {
            // Simulate populated inodes proportionally when data is used
            files.saturating_sub(1_000)
        } else {
            files
        };
        StatvfsSample {
            vfs_path: vfs_path.to_string(),
            remote_path: vfs_path.to_string(),
            fsid,
            fragment_size: frag,
            total_bytes,
            free_total_bytes: free_bytes,
            free_bytes,
            files,
            files_free,
            files_avail: files_free,
            read_only,
        }
    }

    #[test]
    fn synology_ds1815_multi_volume_excludes_small_os_root_and_deduplicates_shared_folders() {
        let now = Instant::now();
        // Exact Synology DSM 7.x `/dev/md0` root partition (~7.81 GiB total, ~5.90 GiB free)
        let root = mk_sample("/", 0x100, 4096, 8_385_923_645, 6_335_076_762, 500_000, false);

        let children = vec![
            // Four shared folders bind-mounted on `/volume1` (16 TiB, 7.5 TiB free)
            mk_sample("/Media", 0x200, 4096, 16 * TIB, 7 * TIB + 512 * GIB, 0, false),
            mk_sample("/Backup", 0x200, 4096, 16 * TIB, 7 * TIB + 512 * GIB, 0, false),
            mk_sample("/Photo", 0x200, 4096, 16 * TIB, 7 * TIB + 512 * GIB, 0, false),
            mk_sample("/homes", 0x200, 4096, 16 * TIB, 7 * TIB + 512 * GIB, 0, false),
            // Second RAID pool `/volume2` (12 TiB, 4.0 TiB free)
            mk_sample("/Archive", 0x300, 4096, 12 * TIB, 4 * TIB, 0, false),
            // SSD volume `/volume3` (2 TiB, 1.25 TiB free)
            mk_sample("/Fast", 0x400, 4096, 2 * TIB, TIB + 256 * GIB, 0, false),
        ];

        let (report, slots) = aggregate_statvfs_samples(true, root, children, now);
        assert_eq!(slots.len(), 3, "expected 3 unique physical volumes (OS root excluded)");
        assert_eq!(report.volumes.len(), 3);
        assert_eq!(report.summary.total_bytes, 30 * TIB);
        assert_eq!(report.summary.free_bytes, 12 * TIB + 768 * GIB);

        // Verify shared folders on `/volume1` were grouped together, never double-counted
        let vol1 = report
            .volumes
            .iter()
            .find(|v| v.total_bytes == 16 * TIB)
            .expect("vol1 present");
        assert_eq!(vol1.paths, vec!["/Backup", "/Media", "/Photo", "/homes"]);
    }

    #[test]
    fn identical_empty_ext4_volumes_are_not_merged_while_zfs_pool_datasets_are_deduplicated() {
        let now = Instant::now();
        let root = mk_sample("/", 1, 4096, 8 * GIB, 6 * GIB, 500_000, false);

        // Case A: Two brand-new identical empty 8 TiB ext4/Btrfs volumes (different fsid, 4K blocks)
        let ext4_children = vec![
            mk_sample("/volume1", 10, 4096, 8 * TIB, 8 * TIB, 500_000_000, false),
            mk_sample("/volume2", 20, 4096, 8 * TIB, 8 * TIB, 500_000_000, false),
        ];
        let (ext4_rep, _) = aggregate_statvfs_samples(true, root.clone(), ext4_children, now);
        assert_eq!(ext4_rep.volumes.len(), 2, "two distinct empty ext4 volumes must NOT merge");
        assert_eq!(ext4_rep.summary.total_bytes, 16 * TIB);
        assert_eq!(ext4_rep.summary.free_bytes, 16 * TIB);

        // Case B: OpenZFS pool with 3 datasets sharing 7.5 TiB pool_avail (128 KiB recordsize,
        // different fsid per dataset, total_i = used_i + pool_avail)
        let pool_avail = 7 * TIB + 512 * GIB;
        let zfs_children = vec![
            mk_sample("/tank/media", 1001, 131_072, 5 * TIB + pool_avail, pool_avail, 16_000_000_000, false),
            mk_sample("/tank/backup", 1002, 131_072, 3 * TIB + pool_avail, pool_avail, 16_000_000_000, false),
            mk_sample("/tank/docs", 1003, 131_072, pool_avail, pool_avail, 16_000_000_000, false),
        ];
        let (zfs_rep, zfs_slots) = aggregate_statvfs_samples(true, root, zfs_children, now);
        assert_eq!(zfs_rep.volumes.len(), 1, "ZFS sibling datasets on same pool must collapse to 1 pool");
        assert_eq!(zfs_rep.summary.free_bytes, pool_avail, "pool_avail must never be triple-counted");
        assert_eq!(
            zfs_rep.summary.total_bytes,
            8 * TIB + pool_avail,
            "reconstructed ZFS pool total must equal sum(used_i) + shared pool_avail"
        );
        assert_eq!(zfs_slots[0].zfs_member_paths.len(), 3);
    }

    #[test]
    fn linux_vps_large_root_is_retained_and_readonly_submounts_excluded() {
        let now = Instant::now();
        let root = mk_sample("/", 1, 4096, 500 * GIB, 300 * GIB, 30_000_000, false);
        let children = vec![
            mk_sample("/mnt/usb", 2, 4096, 64 * GIB, 10 * GIB, 4_000_000, false),
            mk_sample("/iso", 3, 4096, 4 * GIB, 0, 100, true), // read-only ISO mount
        ];
        let (rep, _) = aggregate_statvfs_samples(true, root, children, now);
        assert_eq!(rep.volumes.len(), 2);
        assert_eq!(rep.summary.total_bytes, 564 * GIB);
        assert_eq!(rep.summary.free_bytes, 310 * GIB);
    }

    #[test]
    fn synology_btrfs_subvolumes_and_ecryptfs_shares_with_distinct_fsid_deduplicate_without_false_merging() {
        let now = Instant::now();
        let root = mk_sample("/", 0x100, 4096, 8_385_923_645, 6_335_076_762, 500_000, false);

        // 1. Synology Btrfs volume1 (16 TiB, 7.5 TiB free, dynamic inodes = 0) with 3 separate
        //    shared folders reporting DIFFERENT `fsid` (e.g., Btrfs subvolumes & eCryptfs encrypted
        //    share) + 128 KiB concurrent-write jitter during the same 1-RTT probe batch.
        let vol1_free = 7 * TIB + 512 * GIB;
        let children = vec![
            mk_sample("/Media", 0x201, 4096, 16 * TIB, vol1_free, 0, false),
            mk_sample("/Backup", 0x202, 4096, 16 * TIB, vol1_free, 0, false),
            mk_sample("/SecretVault", 0x203, 4096, 16 * TIB, vol1_free - 128 * 1024, 0, false),
            // 2. Two independent identical-model 8 TiB drives with DIFFERENT usage must stay separate
            mk_sample("/Bay5", 0x501, 4096, 8 * TIB, 5 * TIB, 0, false),
            mk_sample("/Bay6", 0x502, 4096, 8 * TIB, 2 * TIB, 0, false),
            // 3. Two independent 100%-full identical 4 TiB drives must NEVER merge
            mk_sample("/FullA", 0x601, 4096, 4 * TIB, 0, 0, false),
            mk_sample("/FullB", 0x602, 4096, 4 * TIB, 0, 0, false),
            // 4. Two freshly formatted empty 10 TiB ext4 drives (~1.5% inode-table metadata, 11 used inodes) must NEVER merge
            StatvfsSample {
                vfs_path: String::from("/EmptyExt4A"),
                remote_path: String::from("/EmptyExt4A"),
                fsid: 0x701,
                fragment_size: 4096,
                total_bytes: 10 * TIB,
                free_total_bytes: 10 * TIB - 150 * GIB, // ~1.5% ext4 inode-table overhead
                free_bytes: 10 * TIB - 650 * GIB,
                files: 300_000_000,
                files_free: 299_999_989, // only 11 inodes used
                files_avail: 299_999_989,
                read_only: false,
            },
            StatvfsSample {
                vfs_path: String::from("/EmptyExt4B"),
                remote_path: String::from("/EmptyExt4B"),
                fsid: 0x702,
                fragment_size: 4096,
                total_bytes: 10 * TIB,
                free_total_bytes: 10 * TIB - 150 * GIB,
                free_bytes: 10 * TIB - 650 * GIB,
                files: 300_000_000,
                files_free: 299_999_989,
                files_avail: 299_999_989,
                read_only: false,
            },
        ];

        let (report, slots) = aggregate_statvfs_samples(true, root.clone(), children, now);
        // Expected unique volumes: 1 (Media+Backup+SecretVault) + 2 (Bay5, Bay6) + 2 (FullA, FullB) + 2 (EmptyExt4A, EmptyExt4B) = 7
        assert_eq!(slots.len(), 7, "expected 7 unique physical volumes: {:?}", report.volumes);
        let vol1 = report
            .volumes
            .iter()
            .find(|v| v.total_bytes == 16 * TIB)
            .expect("merged 16 TiB volume1 present");
        assert_eq!(vol1.paths, vec!["/Backup", "/Media", "/SecretVault"]);

        // 5. Server reporting `fsid == 0` with two identical 8 TiB drives at different usage must NOT over-merge,
        //    while two shares on the same 8 TiB drive DO merge cleanly.
        let zero_fsid_children = vec![
            mk_sample("/DriveA_Share1", 0, 4096, 8 * TIB, 5 * TIB, 0, false),
            mk_sample("/DriveA_Share2", 0, 4096, 8 * TIB, 5 * TIB, 0, false),
            mk_sample("/DriveB_Share1", 0, 4096, 8 * TIB, 2 * TIB, 0, false),
        ];
        let (zero_rep, _) = aggregate_statvfs_samples(true, root, zero_fsid_children, now);
        assert_eq!(zero_rep.volumes.len(), 2, "fsid==0 must merge same-drive shares without collapsing different-usage drives");
        let drive_a = zero_rep
            .volumes
            .iter()
            .find(|v| v.free_bytes == 5 * TIB)
            .expect("DriveA present");
        assert_eq!(drive_a.paths, vec!["/DriveA_Share1", "/DriveA_Share2"]);
    }

    #[test]
    fn discovery_skip_rules_filter_synology_and_os_directories() {
        assert!(is_skippable_discovery_dir("@eaDir", false));
        assert!(is_skippable_discovery_dir("#recycle", false));
        assert!(is_skippable_discovery_dir(".DS_Store", false));
        assert!(is_skippable_discovery_dir("proc", true));
        assert!(is_skippable_discovery_dir("usr", true));
        assert!(!is_skippable_discovery_dir("volume1", true));
        assert!(!is_skippable_discovery_dir("homes", true));
        assert!(!is_skippable_discovery_dir("mnt", true));
        assert!(is_mount_container_name("mnt"));
        assert!(is_mount_container_name("share"));
        assert!(is_mount_container_name("srv"));
        assert!(!is_mount_container_name("volume1"));
    }
}

