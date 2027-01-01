// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Adaptive two-tier byte-bounded S3-FIFO chunk cache with Singleflight in-flight request
//! coalescing, asynchronous sequential Read-ahead prefetching, and post-flush Write-Through caching.
//!
//! - **Byte-Bounded S3-FIFO RAM Eviction (`Small` 15% / `Main` 85% / `Ghost`):**
//!   Protects hot working-set RAM blocks against 1-shot giant sequential scans (e.g. copying
//!   or streaming a multi-gigabyte video) while turning every L1 read hit into an `O(1)` 2-bit
//!   counter increment (eliminating `BTreeMap` removal/re-insertion on the hot path).
//! - **Cold non-sequential / random seeks:** fetches an aligned sub-chunk (default `256 KiB`)
//!   instead of a full `4 MiB` chunk, cutting random seek bandwidth up to `16x` and slashing
//!   media scrubbing / thumbnail sniffing latency.
//! - **Sequential stream promotion:** once consecutive reads establish a sequential stream,
//!   promotes to full `chunk_size` (`4 MiB ~ 8 MiB`) fetches, evicts overlapping sub-chunks
//!   atomically with zero byte-accounting drift, and drives background Read-ahead workers.
//! - **Small-file & Post-Upload Write-Through:** accepts verified post-flush payloads directly
//!   into `Main` RAM (small files) and streams larger staged uploads into the persistent L2 SSD
//!   block cache so immediate post-write reads hit local storage with zero remote round-trips.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::backend::{BackendError, BackendResult, StorageBackend};
use crate::concurrency::IoSemaphore;
use crate::disk_cache::{ContentFingerprint, DiskBlockCache};

/// Configuration for `ChunkCache`.
#[derive(Clone, Debug)]
pub struct ChunkCacheConfig {
    /// Fixed full-chunk block size in bytes (default: 4 MiB; recommended 4 MiB ~ 8 MiB).
    pub chunk_size: usize,
    /// Adaptive sub-chunk block size in bytes for cold non-sequential / random seeks
    /// (default: 256 KiB). Automatically disabled when `0` or `>= chunk_size`.
    pub sub_chunk_size: usize,
    /// Maximum complete small-file size eligible for post-flush Write-Through caching
    /// (default: 1 MiB; clamped to `chunk_size` and `max_cache_bytes`; `0` disables).
    pub max_write_through_bytes: usize,
    /// Hard upper limit on total cached bytes in RAM (default: 256 MiB).
    pub max_cache_bytes: usize,
    /// Number of upcoming sequential chunks to prefetch ahead (default: 2).
    pub read_ahead_chunks: usize,
    /// Background prefetch worker thread count (default: 2).
    pub prefetch_workers: usize,
    /// Maximum time a foreground read waits for an I/O concurrency permit (default: 30s).
    pub read_permit_timeout: Duration,
    /// Optional shared persistent Level-2 SSD block cache (`S3-FIFO` dual-zone slabs).
    pub disk_cache: Option<Arc<DiskBlockCache>>,
    /// Namespace key isolating this drive/profile inside a shared global `disk_cache` pool.
    pub disk_cache_namespace: String,
}

impl Default for ChunkCacheConfig {
    fn default() -> Self {
        Self {
            chunk_size: 4 * 1024 * 1024,          // 4 MiB full blocks
            sub_chunk_size: 256 * 1024,           // 256 KiB adaptive sub-chunks for cold seeks
            max_write_through_bytes: 1024 * 1024, // 1 MiB small-file write-through cap
            max_cache_bytes: 256 * 1024 * 1024,   // 256 MiB hard ceiling
            read_ahead_chunks: 2,                 // up to 8 MiB read-ahead per sequential stream
            prefetch_workers: 2,
            read_permit_timeout: Duration::from_secs(30),
            disk_cache: None,
            disk_cache_namespace: String::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CacheBlockKey {
    file_id: u64,
    generation: u64,
    /// Exact starting byte offset of this cached block (`chunk_index * chunk_size` for full
    /// chunks; `chunk_start + sub_idx * sub_chunk_size` for sub-chunks).
    start_offset: u64,
    /// `true` for full `chunk_size` blocks (or small files / tail chunks <= `sub_chunk_size`);
    /// `false` for adaptive sub-chunks strictly smaller than the parent full chunk.
    is_full: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum L1Queue {
    Small,
    Main,
}

struct CachedBlock {
    entry_id: u64,
    queue: L1Queue,
    /// 2-bit S3-FIFO access counter (`0..=3`) bumped in `O(1)` on every L1 RAM hit.
    freq: u8,
    /// Zero-copy `Arc<Vec<u8>>` avoiding extra allocation + memcpy of `Arc::<[u8]>::from(Vec)`.
    bytes: Arc<Vec<u8>>,
}

struct S3FifoStore {
    chunk_size: u64,
    next_entry_id: u64,
    current_bytes: usize,
    small_bytes: usize,
    main_bytes: usize,
    max_bytes: usize,
    small_budget: usize,
    ghost_cap: usize,
    blocks: HashMap<CacheBlockKey, CachedBlock>,
    small_queue: VecDeque<(u64, CacheBlockKey)>,
    main_queue: VecDeque<(u64, CacheBlockKey)>,
    ghost_queue: VecDeque<CacheBlockKey>,
    ghost_set: HashSet<CacheBlockKey>,
    /// Per-file count of currently cached blocks enabling `O(1)` fast-path `invalidate_file`.
    file_chunk_counts: HashMap<u64, usize>,
    /// Tracks active sub-chunk `start_offset`s under `(file_id, generation, chunk_index)` so
    /// full-chunk promotion evicts overlapping sub-chunks in `O(1)` without byte-accounting drift.
    sub_chunks_by_parent: HashMap<(u64, u64, u64), Vec<u64>>,
    /// Global generation floor bumped on `clear_all` so all stale in-flight fetches are rejected.
    epoch_floor: u64,
    /// Monotonic per-file version counter bumped whenever a file is mutated or truncated.
    generations: HashMap<u64, u64>,
}

impl S3FifoStore {
    fn new(chunk_size: usize, max_bytes: usize) -> Self {
        let cs = chunk_size.max(4096);
        let small_budget = if max_bytes < cs.saturating_mul(2) {
            0
        } else {
            ((max_bytes.saturating_mul(15)) / 100)
                .max(cs)
                .min(max_bytes - cs)
        };
        let est_blocks = (max_bytes / cs).max(16);
        let ghost_cap = est_blocks.saturating_mul(2).clamp(64, 2048);
        Self {
            chunk_size: cs as u64,
            next_entry_id: 1,
            current_bytes: 0,
            small_bytes: 0,
            main_bytes: 0,
            max_bytes,
            small_budget,
            ghost_cap,
            blocks: HashMap::new(),
            small_queue: VecDeque::new(),
            main_queue: VecDeque::new(),
            ghost_queue: VecDeque::new(),
            ghost_set: HashSet::new(),
            file_chunk_counts: HashMap::new(),
            sub_chunks_by_parent: HashMap::new(),
            epoch_floor: 0,
            generations: HashMap::new(),
        }
    }

    fn current_generation(&self, file_id: u64) -> u64 {
        self.generations
            .get(&file_id)
            .copied()
            .unwrap_or(0)
            .max(self.epoch_floor)
    }

    fn dec_file_count(&mut self, file_id: u64) {
        if let Some(cnt) = self.file_chunk_counts.get_mut(&file_id) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.file_chunk_counts.remove(&file_id);
            }
        }
    }

    fn push_ghost(&mut self, key: CacheBlockKey) {
        if self.ghost_cap == 0 || self.ghost_set.contains(&key) {
            return;
        }
        while self.ghost_queue.len() >= self.ghost_cap {
            if let Some(old) = self.ghost_queue.pop_front() {
                self.ghost_set.remove(&old);
            } else {
                break;
            }
        }
        self.ghost_queue.push_back(key);
        self.ghost_set.insert(key);
    }

    /// Removes `key` from all internal structures in lockstep (`blocks`, queue byte counters,
    /// `current_bytes`, `file_chunk_counts`, and `sub_chunks_by_parent`).
    /// Queue entries use `entry_id`-verified lazy tombstones for `O(1)` removal.
    fn remove_key(&mut self, key: &CacheBlockKey) -> Option<CachedBlock> {
        let removed = self.blocks.remove(key)?;
        let len = removed.bytes.len();
        self.current_bytes = self.current_bytes.saturating_sub(len);
        match removed.queue {
            L1Queue::Small => self.small_bytes = self.small_bytes.saturating_sub(len),
            L1Queue::Main => self.main_bytes = self.main_bytes.saturating_sub(len),
        }
        self.dec_file_count(key.file_id);
        if !key.is_full {
            let parent = (key.file_id, key.generation, key.start_offset / self.chunk_size);
            if let Some(subs) = self.sub_chunks_by_parent.get_mut(&parent) {
                if let Some(pos) = subs.iter().position(|&off| off == key.start_offset) {
                    subs.swap_remove(pos);
                }
                if subs.is_empty() {
                    self.sub_chunks_by_parent.remove(&parent);
                }
            }
        }
        Some(removed)
    }

    /// `O(1)` L1 cache hit: bumps the 2-bit S3-FIFO frequency counter with zero tree mutations.
    fn get(&mut self, key: &CacheBlockKey) -> Option<Arc<Vec<u8>>> {
        let block = self.blocks.get_mut(key)?;
        block.freq = block.freq.saturating_add(1).min(3);
        Some(block.bytes.clone())
    }

    fn contains(&self, key: &CacheBlockKey) -> bool {
        self.blocks.contains_key(key)
    }

    fn evict_from_main(&mut self) -> bool {
        while let Some((eid, key)) = self.main_queue.pop_front() {
            let Some(blk) = self.blocks.get_mut(&key) else {
                continue;
            };
            if blk.entry_id != eid || blk.queue != L1Queue::Main {
                continue;
            }
            if blk.freq > 0 {
                blk.freq -= 1;
                self.main_queue.push_back((eid, key));
            } else {
                let _ = self.remove_key(&key);
                return true;
            }
        }
        false
    }

    fn evict_one(&mut self) -> bool {
        loop {
            if !self.small_queue.is_empty()
                && (self.small_bytes > self.small_budget || self.main_bytes == 0)
            {
                let mut promoted = false;
                while let Some((eid, key)) = self.small_queue.pop_front() {
                    let Some(blk) = self.blocks.get(&key) else {
                        continue;
                    };
                    if blk.entry_id != eid || blk.queue != L1Queue::Small {
                        continue;
                    }
                    if blk.freq > 0 && self.small_budget > 0 && self.small_budget < self.max_bytes {
                        let len = blk.bytes.len();
                        let blk_mut = self.blocks.get_mut(&key).unwrap();
                        blk_mut.queue = L1Queue::Main;
                        blk_mut.freq = 0;
                        self.small_bytes = self.small_bytes.saturating_sub(len);
                        self.main_bytes = self.main_bytes.saturating_add(len);
                        self.main_queue.push_back((eid, key));
                        promoted = true;
                        break;
                    } else {
                        let _ = self.remove_key(&key);
                        self.push_ghost(key);
                        return true;
                    }
                }
                if promoted {
                    continue;
                }
            }

            if self.evict_from_main() {
                return true;
            }

            // Fallback when Main is empty (e.g. incoming block larger than free tail space)
            while let Some((eid, key)) = self.small_queue.pop_front() {
                if self
                    .blocks
                    .get(&key)
                    .is_some_and(|b| b.entry_id == eid && b.queue == L1Queue::Small)
                {
                    let _ = self.remove_key(&key);
                    self.push_ghost(key);
                    return true;
                }
            }
            return false;
        }
    }

    fn compact_queues_if_needed(&mut self) {
        let cap_hint = self.blocks.len().saturating_mul(2).saturating_add(64);
        if self.small_queue.len() > cap_hint {
            let blocks = &self.blocks;
            self.small_queue.retain(|(eid, k)| {
                blocks
                    .get(k)
                    .is_some_and(|b| b.entry_id == *eid && b.queue == L1Queue::Small)
            });
        }
        if self.main_queue.len() > cap_hint {
            let blocks = &self.blocks;
            self.main_queue.retain(|(eid, k)| {
                blocks
                    .get(k)
                    .is_some_and(|b| b.entry_id == *eid && b.queue == L1Queue::Main)
            });
        }
    }

    fn insert(&mut self, key: CacheBlockKey, bytes: Arc<Vec<u8>>) -> bool {
        self.insert_with_hint(key, bytes, false)
    }

    fn insert_with_hint(
        &mut self,
        key: CacheBlockKey,
        bytes: Arc<Vec<u8>>,
        prefer_main: bool,
    ) -> bool {
        if bytes.is_empty() || bytes.len() > self.max_bytes {
            return false;
        }
        // Only cache if generation is still current for `file_id`
        if self.current_generation(key.file_id) != key.generation {
            return false;
        }

        let chunk_index = key.start_offset / self.chunk_size;
        if key.is_full {
            // Promoting to a full chunk: drop any overlapping sub-chunks under this chunk FIRST
            // so their bytes are freed before running the `max_bytes` S3-FIFO eviction loop.
            if let Some(sub_offsets) = self
                .sub_chunks_by_parent
                .remove(&(key.file_id, key.generation, chunk_index))
            {
                for sub_off in sub_offsets {
                    let sub_key = CacheBlockKey {
                        file_id: key.file_id,
                        generation: key.generation,
                        start_offset: sub_off,
                        is_full: false,
                    };
                    if let Some(removed) = self.blocks.remove(&sub_key) {
                        let len = removed.bytes.len();
                        self.current_bytes = self.current_bytes.saturating_sub(len);
                        match removed.queue {
                            L1Queue::Small => {
                                self.small_bytes = self.small_bytes.saturating_sub(len);
                            }
                            L1Queue::Main => {
                                self.main_bytes = self.main_bytes.saturating_sub(len);
                            }
                        }
                        self.dec_file_count(sub_key.file_id);
                    }
                }
            }
        } else {
            // Sub-chunk insert raced with a full-chunk promotion: ignore to avoid redundant RAM.
            let full_key = CacheBlockKey {
                file_id: key.file_id,
                generation: key.generation,
                start_offset: chunk_index * self.chunk_size,
                is_full: true,
            };
            if self.blocks.contains_key(&full_key) {
                return false;
            }
        }

        let _ = self.remove_key(&key);

        let was_in_ghost = self.ghost_set.remove(&key);
        let target_queue = if self.small_budget == 0 || prefer_main || was_in_ghost {
            L1Queue::Main
        } else {
            L1Queue::Small
        };

        while self.current_bytes + bytes.len() > self.max_bytes {
            if !self.evict_one() {
                break;
            }
        }

        let entry_id = self.next_entry_id;
        self.next_entry_id = self.next_entry_id.wrapping_add(1).max(1);
        let len = bytes.len();
        self.current_bytes += len;
        match target_queue {
            L1Queue::Small => {
                self.small_bytes += len;
                self.small_queue.push_back((entry_id, key));
            }
            L1Queue::Main => {
                self.main_bytes += len;
                self.main_queue.push_back((entry_id, key));
            }
        }
        *self.file_chunk_counts.entry(key.file_id).or_insert(0) += 1;
        if !key.is_full {
            self.sub_chunks_by_parent
                .entry((key.file_id, key.generation, chunk_index))
                .or_default()
                .push(key.start_offset);
        }
        self.blocks.insert(
            key,
            CachedBlock {
                entry_id,
                queue: target_queue,
                freq: 0,
                bytes,
            },
        );
        self.compact_queues_if_needed();
        true
    }

    fn invalidate_file(&mut self, file_id: u64) -> u64 {
        let next_gen = self.current_generation(file_id) + 1;
        self.generations.insert(file_id, next_gen);

        // O(1) fast path: if `file_id` has zero cached blocks in RAM (e.g. sequential upload of a
        // new file), skip scanning `self.blocks` and skip `Vec` heap allocation entirely!
        if self.file_chunk_counts.get(&file_id).copied().unwrap_or(0) == 0 {
            return next_gen;
        }

        let stale_keys: Vec<CacheBlockKey> = self
            .blocks
            .keys()
            .filter(|k| k.file_id == file_id)
            .copied()
            .collect();
        for k in stale_keys {
            let _ = self.remove_key(&k);
        }
        self.compact_queues_if_needed();
        next_gen
    }

    /// Atomically verifies `expected_generation`, advances the file generation (invalidating any
    /// pre-flush in-flight reads), and caches `bytes` directly into `Main` as complete chunk 0.
    fn put_complete_small_file(
        &mut self,
        file_id: u64,
        expected_generation: u64,
        bytes: Arc<Vec<u8>>,
    ) -> Option<u64> {
        if bytes.is_empty() || bytes.len() > self.max_bytes {
            return None;
        }
        if self.current_generation(file_id) != expected_generation {
            return None;
        }
        let new_gen = self.invalidate_file(file_id);
        let key = CacheBlockKey {
            file_id,
            generation: new_gen,
            start_offset: 0,
            is_full: true,
        };
        if self.insert_with_hint(key, bytes, true) {
            Some(new_gen)
        } else {
            None
        }
    }

    fn clear_all(&mut self) {
        let max_gen = self
            .generations
            .values()
            .copied()
            .max()
            .unwrap_or(0)
            .max(self.epoch_floor);
        self.epoch_floor = max_gen + 1;
        self.generations.clear();
        self.blocks.clear();
        self.small_queue.clear();
        self.main_queue.clear();
        self.ghost_queue.clear();
        self.ghost_set.clear();
        self.file_chunk_counts.clear();
        self.sub_chunks_by_parent.clear();
        self.current_bytes = 0;
        self.small_bytes = 0;
        self.main_bytes = 0;
    }

    #[cfg(test)]
    fn assert_invariants(&self) {
        let mut sum_small = 0usize;
        let mut sum_main = 0usize;
        let mut recomputed_counts: HashMap<u64, usize> = HashMap::new();
        let mut recomputed_subs: HashMap<(u64, u64, u64), usize> = HashMap::new();
        for (k, blk) in &self.blocks {
            assert!(blk.freq <= 3, "S3-FIFO freq out of bounds: {}", blk.freq);
            match blk.queue {
                L1Queue::Small => sum_small += blk.bytes.len(),
                L1Queue::Main => sum_main += blk.bytes.len(),
            }
            *recomputed_counts.entry(k.file_id).or_insert(0) += 1;
            let parent = (k.file_id, k.generation, k.start_offset / self.chunk_size);
            if k.is_full {
                assert!(
                    !self.sub_chunks_by_parent.contains_key(&parent),
                    "full chunk coexists with sub-chunks for {parent:?}"
                );
            } else {
                *recomputed_subs.entry(parent).or_insert(0) += 1;
            }
        }
        assert_eq!(self.small_bytes, sum_small, "small_bytes accounting drift");
        assert_eq!(self.main_bytes, sum_main, "main_bytes accounting drift");
        assert_eq!(
            self.current_bytes,
            sum_small + sum_main,
            "current_bytes accounting drift"
        );
        assert!(
            self.current_bytes <= self.max_bytes,
            "current_bytes {} exceeded max_bytes {}",
            self.current_bytes,
            self.max_bytes
        );
        assert_eq!(
            self.file_chunk_counts, recomputed_counts,
            "file_chunk_counts accounting drift"
        );
        assert_eq!(
            self.sub_chunks_by_parent.len(),
            recomputed_subs.len(),
            "sub_chunks_by_parent parent map drift"
        );
        for (parent, offsets) in &self.sub_chunks_by_parent {
            assert!(!offsets.is_empty(), "empty sub_chunks vec for {parent:?}");
            assert_eq!(
                offsets.len(),
                recomputed_subs.get(parent).copied().unwrap_or(0),
                "sub_chunks count mismatch for {parent:?}"
            );
            for &off in offsets {
                let sub_key = CacheBlockKey {
                    file_id: parent.0,
                    generation: parent.1,
                    start_offset: off,
                    is_full: false,
                };
                assert!(
                    self.blocks.contains_key(&sub_key),
                    "dangling sub-chunk offset {off} for {parent:?}"
                );
            }
        }
    }
}

struct InFlightSlot {
    result: Mutex<Option<BackendResult<Arc<Vec<u8>>>>>,
    cvar: Condvar,
}

struct PrefetchJob {
    remote_path: String,
    file_id: u64,
    generation: u64,
    chunk_index: u64,
    known_file_size: u64,
    last_write_time: u64,
    etag: Option<String>,
}

struct BlockReadResult {
    bytes: Arc<Vec<u8>>,
    block_start: u64,
    block_max_len: usize,
    is_full: bool,
    from_l1_ram: bool,
}

struct CacheCore<B: StorageBackend> {
    backend: Arc<B>,
    semaphore: Arc<IoSemaphore>,
    disk_cache: Option<Arc<DiskBlockCache>>,
    disk_cache_namespace: String,
    chunk_size: usize,
    sub_chunk_size: usize,
    permit_timeout: Duration,
    store: Mutex<S3FifoStore>,
    inflight: Mutex<HashMap<CacheBlockKey, Arc<InFlightSlot>>>,
    pub cache_hits: AtomicUsize,
    pub l2_hits: AtomicUsize,
    pub cache_misses: AtomicUsize,
    pub coalesced_waits: AtomicUsize,
    pub prefetched_chunks: AtomicUsize,
    pub sub_chunk_fetches: AtomicUsize,
    pub full_chunk_fetches: AtomicUsize,
}

impl<B: StorageBackend> CacheCore<B> {
    #[allow(clippy::too_many_arguments)]
    fn fetch_or_get_block(
        &self,
        remote_path: &str,
        file_id: u64,
        generation: u64,
        cur_offset: u64,
        known_file_size: u64,
        fingerprint: Option<ContentFingerprint<'_>>,
        prefer_sub_chunk: bool,
        is_prefetch: bool,
    ) -> BackendResult<BlockReadResult> {
        let chunk_sz = self.chunk_size as u64;
        let chunk_index = cur_offset / chunk_sz;
        let chunk_start = chunk_index
            .checked_mul(chunk_sz)
            .ok_or(BackendError::InvalidPath)?;
        let full_key = CacheBlockKey {
            file_id,
            generation,
            start_offset: chunk_start,
            is_full: true,
        };
        let full_max_len = self.chunk_size;

        let sub_candidate: Option<(CacheBlockKey, usize)> = if !is_prefetch
            && self.sub_chunk_size < self.chunk_size
        {
            let within_chunk = (cur_offset - chunk_start) as usize;
            let sub_idx = within_chunk / self.sub_chunk_size;
            let sub_rel = sub_idx * self.sub_chunk_size;
            let sub_start = chunk_start + sub_rel as u64;
            let sub_max_len = self.sub_chunk_size.min(self.chunk_size - sub_rel);
            Some((
                CacheBlockKey {
                    file_id,
                    generation,
                    start_offset: sub_start,
                    is_full: false,
                },
                sub_max_len,
            ))
        } else {
            None
        };

        // 1. Check LRU cache first: prefer full chunk, then cached sub-chunk (for foreground reads).
        {
            let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(hit) = store.get(&full_key) {
                if !is_prefetch {
                    self.cache_hits.fetch_add(1, Ordering::Relaxed);
                }
                return Ok(BlockReadResult {
                    bytes: hit,
                    block_start: full_key.start_offset,
                    block_max_len: full_max_len,
                    is_full: true,
                    from_l1_ram: true,
                });
            }
            if let Some((sub_key, sub_max_len)) = sub_candidate {
                if let Some(hit) = store.get(&sub_key) {
                    if !is_prefetch {
                        self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    }
                    return Ok(BlockReadResult {
                        bytes: hit,
                        block_start: sub_key.start_offset,
                        block_max_len: sub_max_len,
                        is_full: false,
                        from_l1_ram: true,
                    });
                }
            }
        }

        // Only use sub-chunk fetch on a cold miss if the parent full chunk is strictly larger
        // than `sub_chunk_size` (small files and small EOF tail chunks fetch identically as full).
        let full_remaining = known_file_size.saturating_sub(chunk_start);
        let use_sub_fetch = prefer_sub_chunk
            && !is_prefetch
            && sub_candidate.is_some()
            && full_remaining > self.sub_chunk_size as u64;

        // 2. Singleflight registration: coalesce concurrent requests for the same block (and also
        // coalesce foreground sub-chunk reads onto an already in-flight covering full chunk!).
        let (fetch_key, fetch_max_len, slot, is_leader) = {
            let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            // Re-check store under inflight lock to close the insert race window
            {
                let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(hit) = store.get(&full_key) {
                    if !is_prefetch {
                        self.cache_hits.fetch_add(1, Ordering::Relaxed);
                    }
                    return Ok(BlockReadResult {
                        bytes: hit,
                        block_start: full_key.start_offset,
                        block_max_len: full_max_len,
                        is_full: true,
                        from_l1_ram: true,
                    });
                }
                if let Some((sub_key, sub_max_len)) = sub_candidate {
                    if let Some(hit) = store.get(&sub_key) {
                        self.cache_hits.fetch_add(1, Ordering::Relaxed);
                        return Ok(BlockReadResult {
                            bytes: hit,
                            block_start: sub_key.start_offset,
                            block_max_len: sub_max_len,
                            is_full: false,
                            from_l1_ram: true,
                        });
                    }
                }
            }

            if let Some(existing_full) = inflight.get(&full_key) {
                (full_key, full_max_len, existing_full.clone(), false)
            } else if use_sub_fetch {
                let (sub_key, sub_max_len) = sub_candidate.unwrap();
                if let Some(existing_sub) = inflight.get(&sub_key) {
                    (sub_key, sub_max_len, existing_sub.clone(), false)
                } else {
                    let new_slot = Arc::new(InFlightSlot {
                        result: Mutex::new(None),
                        cvar: Condvar::new(),
                    });
                    inflight.insert(sub_key, new_slot.clone());
                    (sub_key, sub_max_len, new_slot, true)
                }
            } else {
                let new_slot = Arc::new(InFlightSlot {
                    result: Mutex::new(None),
                    cvar: Condvar::new(),
                });
                inflight.insert(full_key, new_slot.clone());
                (full_key, full_max_len, new_slot, true)
            }
        };

        if !is_leader {
            if is_prefetch {
                return Ok(BlockReadResult {
                    bytes: Arc::new(Vec::new()),
                    block_start: fetch_key.start_offset,
                    block_max_len: fetch_max_len,
                    is_full: fetch_key.is_full,
                    from_l1_ram: false,
                });
            }
            self.coalesced_waits.fetch_add(1, Ordering::Relaxed);
            let mut res_guard = slot.result.lock().unwrap_or_else(|e| e.into_inner());
            while res_guard.is_none() {
                res_guard = slot
                    .cvar
                    .wait(res_guard)
                    .unwrap_or_else(|e| e.into_inner());
            }
            let bytes = res_guard.as_ref().unwrap().clone()?;
            return Ok(BlockReadResult {
                bytes,
                block_start: fetch_key.start_offset,
                block_max_len: fetch_max_len,
                is_full: fetch_key.is_full,
                from_l1_ram: false,
            });
        }

        if !is_prefetch {
            self.cache_misses.fetch_add(1, Ordering::Relaxed);
        }
        if fetch_key.is_full {
            self.full_chunk_fetches.fetch_add(1, Ordering::Relaxed);
        } else {
            self.sub_chunk_fetches.fetch_add(1, Ordering::Relaxed);
        }

        // RAII guard guaranteeing follower threads are ALWAYS woken and inflight slot is cleaned up
        struct LeaderFinishGuard<'a, B: StorageBackend> {
            core: &'a CacheCore<B>,
            key: CacheBlockKey,
            slot: Arc<InFlightSlot>,
            completed: bool,
        }
        impl<B: StorageBackend> Drop for LeaderFinishGuard<'_, B> {
            fn drop(&mut self) {
                self.core
                    .inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&self.key);
                if !self.completed {
                    let mut guard = self.slot.result.lock().unwrap_or_else(|e| e.into_inner());
                    *guard = Some(Err(BackendError::Io(String::from(
                        "chunk fetch aborted unexpectedly",
                    ))));
                    self.slot.cvar.notify_all();
                }
            }
        }
        let mut finish_guard = LeaderFinishGuard {
            core: self,
            key: fetch_key,
            slot: slot.clone(),
            completed: false,
        };

        // 3. Check persistent L2 SSD cache BEFORE consuming remote network permits!
        let fetch_result: BackendResult<Arc<Vec<u8>>> = (|| {
            let target_len = if known_file_size > fetch_key.start_offset {
                fetch_max_len.min(
                    (known_file_size - fetch_key.start_offset).min(usize::MAX as u64) as usize,
                )
            } else {
                0
            };
            if target_len == 0 {
                return Ok(Arc::new(Vec::new()));
            }

            if let (Some(dc), Some(fp)) = (&self.disk_cache, fingerprint) {
                let l2_hit = if fetch_key.is_full {
                    let k_full =
                        dc.block_key(&self.disk_cache_namespace, remote_path, fp, chunk_start, true);
                    dc.get_by_key(&k_full, true)
                } else {
                    let k_sub = dc.block_key(
                        &self.disk_cache_namespace,
                        remote_path,
                        fp,
                        fetch_key.start_offset,
                        false,
                    );
                    if let Some(sub_bytes) = dc.get_by_key(&k_sub, false) {
                        Some(sub_bytes)
                    } else {
                        // Also check if a covering full 4 MiB block is already persisted on L2 SSD!
                        let k_full = dc.block_key(
                            &self.disk_cache_namespace,
                            remote_path,
                            fp,
                            chunk_start,
                            true,
                        );
                        dc.get_by_key(&k_full, true).and_then(|full_bytes| {
                            let rel = (fetch_key.start_offset - chunk_start) as usize;
                            if rel < full_bytes.len() {
                                let end = (rel + target_len).min(full_bytes.len());
                                Some(Arc::new(full_bytes[rel..end].to_vec()))
                            } else {
                                None
                            }
                        })
                    }
                };

                if let Some(arc) = l2_hit {
                    if !arc.is_empty() {
                        self.l2_hits.fetch_add(1, Ordering::Relaxed);
                        let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
                        let inserted = store.insert(fetch_key, arc.clone());
                        if is_prefetch && inserted {
                            self.prefetched_chunks.fetch_add(1, Ordering::Relaxed);
                        }
                        return Ok(arc);
                    }
                }
            }

            // 4. L2 miss: acquire concurrency semaphore permit and read exact bounded byte slice remotely
            let _permit = if is_prefetch {
                // Low-priority prefetch waits briefly rather than blocking forever
                self.semaphore
                    .acquire_timeout(Duration::from_millis(500))?
            } else {
                self.semaphore.acquire_timeout(self.permit_timeout)?
            };

            let mut raw = vec![0u8; target_len];
            let t_rem = self.disk_cache.as_ref().map(|_| Instant::now());
            let n = self
                .backend
                .read_at(remote_path, fetch_key.start_offset, &mut raw)?;
            if let (Some(dc), Some(t0)) = (&self.disk_cache, t_rem) {
                if n > 0 {
                    let us = t0.elapsed().as_micros().min(u64::MAX as u128) as u64;
                    dc.record_remote_read(n as u64, us);
                }
            }
            raw.truncate(n);
            if raw.capacity() > n.saturating_add(64 * 1024) {
                raw.shrink_to_fit();
            }
            let arc = Arc::new(raw);

            if !arc.is_empty() {
                let (gen_current, inserted) = {
                    let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
                    let cur = store.current_generation(fetch_key.file_id) == fetch_key.generation;
                    let ins = if cur {
                        store.insert(fetch_key, arc.clone())
                    } else {
                        false
                    };
                    (cur, ins)
                };
                if gen_current {
                    if is_prefetch && inserted {
                        self.prefetched_chunks.fetch_add(1, Ordering::Relaxed);
                    }
                    if let (Some(dc), Some(fp)) = (&self.disk_cache, fingerprint) {
                        let l2_key = dc.block_key(
                            &self.disk_cache_namespace,
                            remote_path,
                            fp,
                            fetch_key.start_offset,
                            fetch_key.is_full,
                        );
                        dc.put_async_for_path(
                            &self.disk_cache_namespace,
                            remote_path,
                            l2_key,
                            fetch_key.is_full,
                            arc.clone(),
                        );
                    }
                }
            }
            Ok(arc)
        })();

        {
            let mut res_guard = slot.result.lock().unwrap_or_else(|e| e.into_inner());
            *res_guard = Some(fetch_result.clone());
            finish_guard.completed = true;
            slot.cvar.notify_all();
        }

        let bytes = fetch_result?;
        Ok(BlockReadResult {
            bytes,
            block_start: fetch_key.start_offset,
            block_max_len: fetch_max_len,
            is_full: fetch_key.is_full,
            from_l1_ram: false,
        })
    }
}

#[derive(Debug)]
struct SeqState {
    last_end_offset: u64,
    seq_streak: usize,
    seq_bytes: u64,
    /// Stores `highest_prefetched_chunk + 1` (`0` means no chunk has been prefetched in this run).
    highest_prefetched_plus_one: u64,
}

impl SeqState {
    const fn new() -> Self {
        Self {
            last_end_offset: u64::MAX,
            seq_streak: 0,
            seq_bytes: 0,
            highest_prefetched_plus_one: 0,
        }
    }
}

/// Per-handle sequential read detector embedded inside open file contexts.
///
/// Distinguishes cold random seeks / tiny header probes from true sequential streaming so
/// `ChunkCache` serves cold seeks via lightweight sub-chunks while seamlessly promoting
/// sequential streams to full chunks + background Read-ahead.
pub struct SeqReadTracker {
    state: Mutex<SeqState>,
}

impl Default for SeqReadTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl SeqReadTracker {
    pub const fn new() -> Self {
        Self {
            state: Mutex::new(SeqState::new()),
        }
    }

    #[inline]
    fn classify(
        is_continuation: bool,
        is_first_at_zero: bool,
        next_streak: usize,
        next_bytes: u64,
        len: usize,
        chunk_size: usize,
        sub_chunk_size: usize,
    ) -> bool {
        let promote_bytes = ((sub_chunk_size / 2).max(4096)) as u64;
        let large_step = (chunk_size / 4).max(4096);
        (is_continuation && next_streak >= 2 && next_bytes >= promote_bytes)
            || ((is_continuation || is_first_at_zero) && len >= large_step)
    }

    /// Inspects whether an incoming read at `(offset, want_len)` should be treated as part of
    /// an established sequential stream (full-chunk mode) vs a cold/random seek (sub-chunk mode).
    fn is_sequential_hint(
        &self,
        offset: u64,
        want_len: usize,
        chunk_size: usize,
        sub_chunk_size: usize,
    ) -> bool {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let is_continuation = st.last_end_offset == offset;
        let is_first_at_zero = offset == 0 && st.last_end_offset == u64::MAX;
        let next_streak = if is_continuation {
            st.seq_streak.saturating_add(1)
        } else {
            1
        };
        let next_bytes = if is_continuation {
            st.seq_bytes.saturating_add(want_len as u64)
        } else {
            want_len as u64
        };
        Self::classify(
            is_continuation,
            is_first_at_zero,
            next_streak,
            next_bytes,
            want_len,
            chunk_size,
            sub_chunk_size,
        )
    }

    /// Commits a completed read of `actual_len` bytes at `offset` and returns `true` if
    /// sequential Read-ahead prefetching should fire.
    fn commit_read(
        &self,
        offset: u64,
        actual_len: usize,
        chunk_size: usize,
        sub_chunk_size: usize,
    ) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let prev_end = st.last_end_offset;
        let is_continuation = prev_end == offset;
        let is_first_at_zero = offset == 0 && prev_end == u64::MAX;

        st.last_end_offset = offset.saturating_add(actual_len as u64);
        if is_continuation {
            st.seq_streak = st.seq_streak.saturating_add(1);
            st.seq_bytes = st.seq_bytes.saturating_add(actual_len as u64);
        } else {
            st.seq_streak = 1;
            st.seq_bytes = actual_len as u64;
            // Reset prefetch high-water mark on random/backward seeks so subsequent
            // sequential playback from the new position triggers Read-ahead cleanly.
            st.highest_prefetched_plus_one = 0;
        }

        Self::classify(
            is_continuation,
            is_first_at_zero,
            st.seq_streak,
            st.seq_bytes,
            actual_len,
            chunk_size,
            sub_chunk_size,
        )
    }

    /// Claims `chunk_index` for background prefetching if it exceeds the run's high-water mark.
    fn claim_prefetch_chunk(&self, chunk_index: u64) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let needed = chunk_index.saturating_add(1);
        if needed > st.highest_prefetched_plus_one {
            st.highest_prefetched_plus_one = needed;
            true
        } else {
            false
        }
    }
}

/// Bounded adaptive two-tier LRU chunk cache with Singleflight and background Read-ahead workers.
pub struct ChunkCache<B: StorageBackend> {
    config: ChunkCacheConfig,
    core: Arc<CacheCore<B>>,
    prefetch_tx: Option<SyncSender<PrefetchJob>>,
    workers: Vec<JoinHandle<()>>,
}

impl<B: StorageBackend> ChunkCache<B> {
    pub fn new(backend: Arc<B>, semaphore: Arc<IoSemaphore>, mut config: ChunkCacheConfig) -> Self {
        config.chunk_size = config.chunk_size.max(4096);
        config.max_cache_bytes = config.max_cache_bytes.max(config.chunk_size);
        if config.sub_chunk_size == 0 || config.sub_chunk_size >= config.chunk_size {
            config.sub_chunk_size = config.chunk_size;
        } else {
            config.sub_chunk_size = config.sub_chunk_size.max(4096);
        }
        if config.max_write_through_bytes > 0 {
            config.max_write_through_bytes = config
                .max_write_through_bytes
                .min(config.chunk_size)
                .min(config.max_cache_bytes);
        }

        if let Some(ref dc) = config.disk_cache {
            dc.track_mount_attached();
        }

        let core = Arc::new(CacheCore {
            backend,
            semaphore,
            disk_cache: config.disk_cache.clone(),
            disk_cache_namespace: config.disk_cache_namespace.clone(),
            chunk_size: config.chunk_size,
            sub_chunk_size: config.sub_chunk_size,
            permit_timeout: config.read_permit_timeout,
            store: Mutex::new(S3FifoStore::new(config.chunk_size, config.max_cache_bytes)),
            inflight: Mutex::new(HashMap::new()),
            cache_hits: AtomicUsize::new(0),
            l2_hits: AtomicUsize::new(0),
            cache_misses: AtomicUsize::new(0),
            coalesced_waits: AtomicUsize::new(0),
            prefetched_chunks: AtomicUsize::new(0),
            sub_chunk_fetches: AtomicUsize::new(0),
            full_chunk_fetches: AtomicUsize::new(0),
        });

        let mut workers = Vec::new();
        let prefetch_tx = if config.read_ahead_chunks > 0 && config.prefetch_workers > 0 {
            let (tx, rx) = mpsc::sync_channel::<PrefetchJob>(64);
            let shared_rx = Arc::new(Mutex::new(rx));
            for idx in 0..config.prefetch_workers {
                let worker_rx = shared_rx.clone();
                let worker_core = core.clone();
                let handle = std::thread::Builder::new()
                    .name(format!("velomount-prefetch-{idx}"))
                    .spawn(move || loop {
                        let job = {
                            let guard = worker_rx.lock().unwrap_or_else(|e| e.into_inner());
                            guard.recv()
                        };
                        let Ok(job) = job else {
                            break;
                        };
                        let Some(chunk_start) = job
                            .chunk_index
                            .checked_mul(worker_core.chunk_size as u64)
                        else {
                            continue;
                        };
                        let key = CacheBlockKey {
                            file_id: job.file_id,
                            generation: job.generation,
                            start_offset: chunk_start,
                            is_full: true,
                        };
                        let should_skip = {
                            let store = worker_core
                                .store
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            store.current_generation(job.file_id) != job.generation
                                || store.contains(&key)
                        };
                        if !should_skip {
                            let fp = if job.last_write_time > 0 || job.etag.is_some() {
                                Some(ContentFingerprint::new(
                                    job.known_file_size,
                                    job.last_write_time,
                                    job.etag.as_deref(),
                                ))
                            } else {
                                None
                            };
                            let _ = worker_core.fetch_or_get_block(
                                &job.remote_path,
                                job.file_id,
                                job.generation,
                                chunk_start,
                                job.known_file_size,
                                fp,
                                false,
                                true,
                            );
                        }
                    })
                    .expect("failed to spawn velomount prefetch worker");
                workers.push(handle);
            }
            Some(tx)
        } else {
            None
        };

        Self {
            config,
            core,
            prefetch_tx,
            workers,
        }
    }

    pub fn current_cached_bytes(&self) -> usize {
        self.core
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .current_bytes
    }

    pub fn max_cache_bytes(&self) -> usize {
        self.config.max_cache_bytes
    }

    pub fn chunk_size(&self) -> usize {
        self.config.chunk_size
    }

    pub fn sub_chunk_size(&self) -> usize {
        self.config.sub_chunk_size
    }

    pub fn effective_write_through_limit(&self) -> usize {
        self.config.max_write_through_bytes
    }

    pub fn stats(&self) -> (usize, usize, usize, usize) {
        (
            self.core.cache_hits.load(Ordering::Relaxed),
            self.core.cache_misses.load(Ordering::Relaxed),
            self.core.coalesced_waits.load(Ordering::Relaxed),
            self.core.prefetched_chunks.load(Ordering::Relaxed),
        )
    }

    /// Returns `(sub_chunk_fetches, full_chunk_fetches)` for adaptive fetch telemetry.
    pub fn adaptive_stats(&self) -> (usize, usize) {
        (
            self.core.sub_chunk_fetches.load(Ordering::Relaxed),
            self.core.full_chunk_fetches.load(Ordering::Relaxed),
        )
    }

    /// Returns total foreground + prefetch blocks served directly from the L2 SSD cache (0 remote RPCs).
    pub fn l2_hit_count(&self) -> usize {
        self.core.l2_hits.load(Ordering::Relaxed)
    }

    /// Returns `true` if a persistent L2 SSD cache is attached and currently healthy.
    pub fn has_healthy_disk_cache(&self) -> bool {
        self.core
            .disk_cache
            .as_ref()
            .is_some_and(|dc| dc.is_healthy())
    }

    /// Asynchronously seeds a single verified post-write full block into the attached L2 SSD cache
    /// (Write-Through) using the authoritative post-upload remote fingerprint.
    pub fn seed_l2_block(
        &self,
        remote_path: &str,
        fingerprint: ContentFingerprint<'_>,
        start_offset: u64,
        bytes: Arc<Vec<u8>>,
    ) {
        if bytes.is_empty() || bytes.len() > self.config.chunk_size {
            return;
        }
        let Some(ref dc) = self.core.disk_cache else {
            return;
        };
        if !dc.is_healthy() {
            return;
        }
        let key = dc.block_key(
            &self.core.disk_cache_namespace,
            remote_path,
            fingerprint,
            start_offset,
            true,
        );
        dc.put_async_for_path(&self.core.disk_cache_namespace, remote_path, key, true, bytes);
    }

    /// Streams a verified post-upload local staging snapshot into the persistent L2 SSD cache in
    /// `chunk_size` blocks (Write-Through) so re-opening freshly uploaded large files hits local
    /// SSD with zero remote re-downloads.
    ///
    /// Automatically skips giant archival files exceeding half the L2 cache budget (or 4 GiB)
    /// and honors the configured L2 preset (`Balanced` write throttle / `Endurance` 2-hit Ghost).
    pub fn seed_l2_from_local_file(
        &self,
        remote_path: &str,
        fingerprint: ContentFingerprint<'_>,
        local_path: &Path,
        expected_size: u64,
    ) -> usize {
        if expected_size == 0 || fingerprint.file_size != expected_size {
            return 0;
        }
        let Some(ref dc) = self.core.disk_cache else {
            return 0;
        };
        if !dc.is_healthy() {
            return 0;
        }
        // Avoid trashing the cache when uploading a single giant backup archive
        let max_seed_bytes = (dc.config().max_bytes / 2).min(4 * 1024 * 1024 * 1024);
        if expected_size > max_seed_bytes {
            return 0;
        }
        let Ok(mut f) = File::open(local_path) else {
            return 0;
        };
        let chunk_sz = self.config.chunk_size.min(dc.config().full_block_size);
        let mut offset = 0u64;
        let mut seeded = 0usize;

        while offset < expected_size {
            let want = chunk_sz.min((expected_size - offset) as usize);
            let mut buf = vec![0u8; want];
            let mut filled = 0usize;
            while filled < want {
                match f.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(_) => return seeded,
                }
            }
            if filled == 0 {
                break;
            }
            buf.truncate(filled);
            let key = dc.block_key(
                &self.core.disk_cache_namespace,
                remote_path,
                fingerprint,
                offset,
                true,
            );
            dc.put_async_for_path(
                &self.core.disk_cache_namespace,
                remote_path,
                key,
                true,
                Arc::new(buf),
            );
            offset += filled as u64;
            seeded += 1;
            if filled < want {
                break;
            }
        }
        seeded
    }

    /// Invalidates all cached blocks (both full chunks and sub-chunks) for `file_id` and bumps
    /// its generation so any in-flight prefetches for older generations cannot re-insert stale data.
    /// Returns the newly assigned generation counter.
    pub fn invalidate_file(&self, file_id: u64) -> u64 {
        self.core
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate_file(file_id)
    }

    /// Surgically invalidates persistent L2 SSD cache entries for `canonical_path` (and
    /// optionally descendants when `include_prefix` is true) on overwrite/delete/rename.
    pub fn invalidate_l2_path(&self, canonical_path: &str, include_prefix: bool) {
        if let Some(ref dc) = self.core.disk_cache {
            if !self.core.disk_cache_namespace.is_empty() {
                dc.invalidate_path(&self.core.disk_cache_namespace, canonical_path, include_prefix);
            }
        }
    }

    /// Populates chunk 0 of `file_id` with a complete small-file payload immediately after a
    /// verified remote flush/close (Write-Through), guarded by `expected_generation`.
    ///
    /// Atomically verifies `expected_generation`, advances the file generation (blocking any
    /// racing pre-flush remote reads from overwriting this data), and inserts `bytes` into the
    /// bounded LRU store. Returns `Some(new_generation)` on insert, or `None` if rejected.
    pub fn put_complete_small_file(
        &self,
        file_id: u64,
        expected_generation: u64,
        bytes: Arc<Vec<u8>>,
    ) -> Option<u64> {
        let limit = self.effective_write_through_limit();
        if limit == 0 || bytes.is_empty() || bytes.len() > limit {
            return None;
        }
        self.core
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .put_complete_small_file(file_id, expected_generation, bytes)
    }

    /// Evicts all cached read blocks across all files and advances the global generation floor
    /// so any pre-refresh in-flight prefetches cannot re-insert stale data.
    pub fn clear_all(&self) {
        self.core
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear_all();
        if let Some(ref dc) = self.core.disk_cache {
            if !self.core.disk_cache_namespace.is_empty() {
                dc.clear_namespace(&self.core.disk_cache_namespace);
            }
        }
    }

    /// Reads `dst.len()` bytes starting at `offset` for `(file_id, remote_path, known_file_size)`
    /// without a content fingerprint (L1 RAM only; kept for legacy callers and unit tests).
    pub fn read_at(
        &self,
        file_id: u64,
        remote_path: &str,
        known_file_size: u64,
        offset: u64,
        dst: &mut [u8],
        tracker: &SeqReadTracker,
    ) -> BackendResult<usize> {
        self.read_at_fingerprinted(
            file_id,
            remote_path,
            known_file_size,
            None,
            offset,
            dst,
            tracker,
        )
    }

    /// Reads `dst.len()` bytes starting at `offset` through the L1 RAM -> L2 SSD -> Remote hierarchy,
    /// adaptively fetching sub-chunks for cold random seeks and promoting to full chunks with
    /// background Read-ahead once sequential streaming is detected.
    #[allow(clippy::too_many_arguments)]
    pub fn read_at_fingerprinted(
        &self,
        file_id: u64,
        remote_path: &str,
        known_file_size: u64,
        fingerprint: Option<ContentFingerprint<'_>>,
        offset: u64,
        dst: &mut [u8],
        tracker: &SeqReadTracker,
    ) -> BackendResult<usize> {
        if dst.is_empty() || offset >= known_file_size {
            return Ok(0);
        }

        let chunk_sz = self.config.chunk_size as u64;
        let max_readable = (known_file_size - offset).min(dst.len() as u64) as usize;
        let is_seq_hint = tracker.is_sequential_hint(
            offset,
            max_readable,
            self.config.chunk_size,
            self.config.sub_chunk_size,
        );
        let prefer_sub_chunk = !is_seq_hint
            && self.config.sub_chunk_size < self.config.chunk_size
            && max_readable <= self.config.sub_chunk_size;

        // Combined single-lock fast path: fetch `generation` and probe L1 RAM for the first block
        // under ONE `store.lock()`, halving global mutex acquisitions on hot L1 reads.
        let first_chunk_start = (offset / chunk_sz) * chunk_sz;
        let first_sub_start = if self.core.sub_chunk_size < self.core.chunk_size {
            let within = (offset - first_chunk_start) as usize;
            let sub_rel = (within / self.core.sub_chunk_size) * self.core.sub_chunk_size;
            Some((
                first_chunk_start + sub_rel as u64,
                self.core.sub_chunk_size.min(self.core.chunk_size - sub_rel),
            ))
        } else {
            None
        };

        let (generation, mut first_l1_hit) = {
            let mut store = self.core.store.lock().unwrap_or_else(|e| e.into_inner());
            let gen = store.current_generation(file_id);
            let full_key = CacheBlockKey {
                file_id,
                generation: gen,
                start_offset: first_chunk_start,
                is_full: true,
            };
            let hit = if let Some(bytes) = store.get(&full_key) {
                self.core.cache_hits.fetch_add(1, Ordering::Relaxed);
                Some(BlockReadResult {
                    bytes,
                    block_start: first_chunk_start,
                    block_max_len: self.core.chunk_size,
                    is_full: true,
                    from_l1_ram: true,
                })
            } else if let Some((sub_start, sub_max_len)) = first_sub_start {
                let sub_key = CacheBlockKey {
                    file_id,
                    generation: gen,
                    start_offset: sub_start,
                    is_full: false,
                };
                store.get(&sub_key).map(|bytes| {
                    self.core.cache_hits.fetch_add(1, Ordering::Relaxed);
                    BlockReadResult {
                        bytes,
                        block_start: sub_start,
                        block_max_len: sub_max_len,
                        is_full: false,
                        from_l1_ram: true,
                    }
                })
            } else {
                None
            };
            (gen, hit)
        };

        let mut total_copied = 0usize;
        let mut last_served_from_sub = false;

        while total_copied < max_readable {
            let cur_offset = offset + total_copied as u64;
            let fetched = if let Some(hit) = first_l1_hit.take() {
                hit
            } else {
                self.core.fetch_or_get_block(
                    remote_path,
                    file_id,
                    generation,
                    cur_offset,
                    known_file_size,
                    fingerprint,
                    prefer_sub_chunk,
                    false,
                )?
            };
            let within_block = (cur_offset - fetched.block_start) as usize;
            if within_block >= fetched.bytes.len() {
                break; // Reached actual remote EOF earlier than cached size
            }

            let avail = fetched.bytes.len() - within_block;
            let to_copy = avail.min(max_readable - total_copied);
            dst[total_copied..total_copied + to_copy]
                .copy_from_slice(&fetched.bytes[within_block..within_block + to_copy]);
            if fetched.from_l1_ram && to_copy > 0 {
                if let Some(ref dc) = self.core.disk_cache {
                    dc.record_l1_ram_hit(to_copy as u64);
                }
            }
            total_copied += to_copy;
            last_served_from_sub = !fetched.is_full;

            // If the backend returned fewer bytes than this block's capacity, we hit actual EOF.
            if fetched.bytes.len() < fetched.block_max_len {
                break;
            }
        }

        // Commit sequential stream state and trigger non-blocking Read-ahead prefetching if eligible.
        if total_copied > 0
            && tracker.commit_read(
                offset,
                total_copied,
                self.config.chunk_size,
                self.config.sub_chunk_size,
            )
            && self.config.read_ahead_chunks > 0
        {
            if let Some(tx) = &self.prefetch_tx {
                let read_end = offset + total_copied as u64;
                let cur_chunk = (read_end - 1) / chunk_sz;
                let total_chunks = known_file_size.div_ceil(chunk_sz);
                let fp_mtime = fingerprint.map(|f| f.last_write_time).unwrap_or(0);
                let fp_etag = fingerprint.and_then(|f| f.etag.map(str::to_string));

                // If the stream just transitioned to sequential while still consuming a sub-chunk
                // inside `cur_chunk`, eagerly promote `cur_chunk` in the background so the upcoming
                // sub-chunk boundary crossing coalesces onto an in-flight full chunk!
                if last_served_from_sub
                    && read_end < cur_chunk.saturating_add(1).saturating_mul(chunk_sz)
                    && known_file_size.saturating_sub(cur_chunk.saturating_mul(chunk_sz))
                        > self.config.sub_chunk_size as u64
                    && tracker.claim_prefetch_chunk(cur_chunk)
                {
                    let _ = tx.try_send(PrefetchJob {
                        remote_path: remote_path.to_string(),
                        file_id,
                        generation,
                        chunk_index: cur_chunk,
                        known_file_size,
                        last_write_time: fp_mtime,
                        etag: fp_etag.clone(),
                    });
                }

                for delta in 1..=(self.config.read_ahead_chunks as u64) {
                    let target_chunk = cur_chunk.saturating_add(delta);
                    if target_chunk >= total_chunks {
                        continue;
                    }
                    if tracker.claim_prefetch_chunk(target_chunk) {
                        let _ = tx.try_send(PrefetchJob {
                            remote_path: remote_path.to_string(),
                            file_id,
                            generation,
                            chunk_index: target_chunk,
                            known_file_size,
                            last_write_time: fp_mtime,
                            etag: fp_etag.clone(),
                        });
                    }
                }
            }
        }

        Ok(total_copied)
    }
}

impl<B: StorageBackend> Drop for ChunkCache<B> {
    fn drop(&mut self) {
        // Drop sender first to signal worker threads to exit cleanly.
        drop(self.prefetch_tx.take());
        for handle in self.workers.drain(..) {
            let _ = handle.join();
        }
        if let Some(ref dc) = self.core.disk_cache {
            dc.track_mount_detached();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{InstrumentedBackend, LocalBackend, WriteStrategy};
    use std::fs;

    #[test]
    fn enforces_strict_byte_ceiling_singleflight_and_read_ahead() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_chunk_test_{}",
            winfsp_dl::now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // Create a 1 MiB test file (16 chunks of 64 KiB each)
        let chunk_sz = 64 * 1024;
        let file_len = 16 * chunk_sz;
        let payload: Vec<u8> = (0..file_len).map(|i| ((i * 7 + 3) % 251) as u8).collect();
        fs::write(tmp.join("movie.mkv"), &payload).unwrap();

        let local = LocalBackend::new(&tmp, WriteStrategy::DirectRandomWrite).unwrap();
        let backend = Arc::new(InstrumentedBackend::new(
            local,
            Duration::from_millis(15),
            Duration::ZERO,
        ));
        let sem = Arc::new(IoSemaphore::new(4));

        // Strict ceiling: at most 4 chunks (256 KiB) in RAM at once!
        let cache = Arc::new(ChunkCache::new(
            backend.clone(),
            sem,
            ChunkCacheConfig {
                chunk_size: chunk_sz,
                sub_chunk_size: chunk_sz, // disabled when == chunk_size
                max_cache_bytes: 4 * chunk_sz,
                read_ahead_chunks: 2,
                prefetch_workers: 2,
                read_permit_timeout: Duration::from_secs(5),
                ..ChunkCacheConfig::default()
            },
        ));

        // 1. Singleflight test: 8 threads simultaneously read chunk 0
        let mut threads = Vec::new();
        for _ in 0..8 {
            let c = cache.clone();
            threads.push(std::thread::spawn(move || {
                let tracker = SeqReadTracker::new();
                let mut buf = vec![0u8; 4096];
                let n = c
                    .read_at(42, "/movie.mkv", file_len as u64, 0, &mut buf, &tracker)
                    .unwrap();
                assert_eq!(n, 4096);
                buf
            }));
        }
        for t in threads {
            let out = t.join().unwrap();
            assert_eq!(&out[..], &payload[..4096]);
        }
        // Only ONE remote read_at call should have fired for all 8 concurrent readers!
        assert_eq!(backend.read_calls.load(Ordering::SeqCst), 1);

        // 2. Sequential read across all 16 chunks (1 MiB) through a 256 KiB max ceiling
        let tracker = SeqReadTracker::new();
        let mut reconstructed = Vec::with_capacity(file_len);
        let mut pos = 0usize;
        while pos < file_len {
            let mut step = vec![0u8; 32 * 1024]; // 32 KiB reads (2 reads per chunk)
            let n = cache
                .read_at(
                    42,
                    "/movie.mkv",
                    file_len as u64,
                    pos as u64,
                    &mut step,
                    &tracker,
                )
                .unwrap();
            assert!(n > 0);
            reconstructed.extend_from_slice(&step[..n]);
            pos += n;
            // Hard byte-budget invariant check at every step!
            assert!(
                cache.current_cached_bytes() <= 4 * chunk_sz,
                "cache exceeded ceiling: {} > {}",
                cache.current_cached_bytes(),
                4 * chunk_sz
            );
            // Brief pause allowing background prefetch workers to run ahead
            std::thread::sleep(Duration::from_millis(4));
        }

        assert_eq!(reconstructed, payload);
        assert!(cache.current_cached_bytes() <= 4 * chunk_sz);
        let (_hits, _misses, coalesced, prefetched) = cache.stats();
        assert!(coalesced >= 1, "expected singleflight coalescing");
        assert!(prefetched >= 1, "expected background read-ahead prefetches");
        cache.core.store.lock().unwrap().assert_invariants();

        drop(cache);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn adaptive_sub_chunk_cuts_random_seek_bandwidth_and_promotes_on_sequential_stream() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_adaptive_subchunk_{}",
            winfsp_dl::now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        // 4 MiB file, 512 KiB full chunks, 32 KiB sub-chunks (16x smaller per random seek!)
        let chunk_sz = 512 * 1024;
        let sub_sz = 32 * 1024;
        let file_len = 8 * chunk_sz; // 4 MiB (8 full chunks)
        let payload: Vec<u8> = (0..file_len)
            .map(|i: usize| ((i.wrapping_mul(29) + 11) % 251) as u8)
            .collect();
        fs::write(tmp.join("video.mp4"), &payload).unwrap();

        let local = LocalBackend::new(&tmp, WriteStrategy::DirectRandomWrite).unwrap();
        let backend = Arc::new(InstrumentedBackend::new(local, Duration::ZERO, Duration::ZERO));
        let sem = Arc::new(IoSemaphore::new(4));

        // Tight 2-full-chunk ceiling (1 MiB) to exercise eviction + promotion under pressure
        let cache = ChunkCache::new(
            backend.clone(),
            sem,
            ChunkCacheConfig {
                chunk_size: chunk_sz,
                sub_chunk_size: sub_sz,
                max_cache_bytes: 2 * chunk_sz,
                read_ahead_chunks: 2,
                prefetch_workers: 2,
                read_permit_timeout: Duration::from_secs(5),
                ..ChunkCacheConfig::default()
            },
        );

        // 1. 8 cold random seeks of 8 KiB each across all 8 distinct full chunks (including a
        //    sub-chunk-straddling seek at +30 KiB..+38 KiB!)
        let tracker = SeqReadTracker::new();
        let seek_offsets = [
            7 * chunk_sz + 100_000, // tail moov atom
            2 * chunk_sz + 4096,
            5 * chunk_sz + 30 * 1024, // straddles 32 KiB sub-chunk boundary!
            0,                        // header sniff
            6 * chunk_sz + 200_000,
            chunk_sz + 16_384,
            4 * chunk_sz + 300_000,
            3 * chunk_sz + 8192,
        ];
        for &off in &seek_offsets {
            let mut buf = vec![0u8; 8 * 1024];
            let n = cache
                .read_at(99, "/video.mp4", file_len as u64, off as u64, &mut buf, &tracker)
                .unwrap();
            assert_eq!(n, buf.len());
            assert_eq!(&buf[..], &payload[off..off + buf.len()]);
            cache.core.store.lock().unwrap().assert_invariants();
        }

        let (sub_fetches, full_fetches) = cache.adaptive_stats();
        let wire_bytes = backend.read_bytes.load(Ordering::SeqCst);
        // 7 single-sub-chunk seeks + 1 boundary-straddling seek (2 sub-chunks) = 9 * 32 KiB = 288 KiB
        // vs 8 * 512 KiB = 4 MiB without sub-chunking (14x reduction!)
        assert_eq!(sub_fetches, 9, "expected 9 sub-chunk fetches");
        assert_eq!(full_fetches, 0, "cold random seeks must not fetch full chunks");
        assert_eq!(wire_bytes, (9 * sub_sz) as u64);
        assert_eq!(cache.stats().3, 0, "cold random seeks must trigger 0 prefetches");

        // 2. Now switch to sequential streaming from offset 0 in 16 KiB steps -> must promote
        //    to full chunks, evict overlapping sub-chunks with 0 byte drift, and engage Read-ahead!
        let seq_tracker = SeqReadTracker::new();
        let mut reconstructed = Vec::with_capacity(file_len);
        let mut pos = 0usize;
        while pos < file_len {
            let mut step = vec![0u8; 16 * 1024];
            let n = cache
                .read_at(
                    99,
                    "/video.mp4",
                    file_len as u64,
                    pos as u64,
                    &mut step,
                    &seq_tracker,
                )
                .unwrap();
            assert!(n > 0);
            reconstructed.extend_from_slice(&step[..n]);
            pos += n;
            assert!(cache.current_cached_bytes() <= 2 * chunk_sz);
            cache.core.store.lock().unwrap().assert_invariants();
        }
        assert_eq!(reconstructed, payload);

        let (_sub_after, full_after) = cache.adaptive_stats();
        assert!(
            full_after >= 7,
            "sequential stream must promote to full chunks (got full_fetches={full_after})"
        );

        drop(cache);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn s3_fifo_store_sub_chunk_promotion_eviction_and_write_through_invariants() {
        let chunk_sz = 256 * 1024;
        let max_bytes = 512 * 1024; // exactly 2 full chunks
        let mut store = S3FifoStore::new(chunk_sz, max_bytes);
        let g0 = store.current_generation(1);

        // Insert 3 sub-chunks inside chunk 0 of file 1 (3 * 32 KiB = 96 KiB)
        for idx in 0..3u64 {
            assert!(store.insert(
                CacheBlockKey {
                    file_id: 1,
                    generation: g0,
                    start_offset: idx * 32 * 1024,
                    is_full: false,
                },
                Arc::new(vec![idx as u8; 32 * 1024]),
            ));
            store.assert_invariants();
        }
        assert_eq!(store.current_bytes, 96 * 1024);

        // Also fill file 2 with a full chunk (256 KiB); total = 352 KiB <= 512 KiB
        let g2 = store.current_generation(2);
        assert!(store.insert(
            CacheBlockKey {
                file_id: 2,
                generation: g2,
                start_offset: 0,
                is_full: true,
            },
            Arc::new(vec![0xBB; chunk_sz]),
        ));
        store.assert_invariants();
        assert_eq!(store.current_bytes, 96 * 1024 + chunk_sz);

        // Promote file 1 chunk 0 to full chunk (256 KiB):
        // MUST drop all 3 overlapping sub-chunks BEFORE LRU eviction so file 2 is NOT evicted!
        assert!(store.insert(
            CacheBlockKey {
                file_id: 1,
                generation: g0,
                start_offset: 0,
                is_full: true,
            },
            Arc::new(vec![0xAA; chunk_sz]),
        ));
        store.assert_invariants();
        assert_eq!(store.current_bytes, 2 * chunk_sz);
        assert!(
            store.contains(&CacheBlockKey {
                file_id: 2,
                generation: g2,
                start_offset: 0,
                is_full: true,
            }),
            "promoting overlapping sub-chunks must not unnecessarily evict unrelated chunks"
        );

        // Late-arriving sub-chunk under an already-cached full chunk must be ignored
        assert!(!store.insert(
            CacheBlockKey {
                file_id: 1,
                generation: g0,
                start_offset: 64 * 1024,
                is_full: false,
            },
            Arc::new(vec![0xCC; 32 * 1024]),
        ));
        store.assert_invariants();

        // Small-file Write-Through advances generation and blocks stale pre-flush reads
        let g_small = store.invalidate_file(7);
        let post_wt_gen = store
            .put_complete_small_file(7, g_small, Arc::new(vec![0x55; 16 * 1024]))
            .expect("write-through insert should succeed on matching generation");
        assert!(post_wt_gen > g_small);
        store.assert_invariants();

        // Pre-flush stale read at `g_small` must be rejected
        assert!(!store.insert(
            CacheBlockKey {
                file_id: 7,
                generation: g_small,
                start_offset: 0,
                is_full: true,
            },
            Arc::new(vec![0x00; 16 * 1024]),
        ));
        // Wrong expected_generation write-through must be rejected
        assert!(store
            .put_complete_small_file(7, g_small, Arc::new(vec![0x99; 16 * 1024]))
            .is_none());
        store.assert_invariants();
    }

    #[test]
    fn clear_all_resets_bytes_and_rejects_stale_generations() {
        let mut store = S3FifoStore::new(256 * 1024, 1024 * 1024);
        let g0 = store.current_generation(7);
        store.insert(
            CacheBlockKey {
                file_id: 7,
                generation: g0,
                start_offset: 0,
                is_full: true,
            },
            Arc::new(vec![1u8; 4096]),
        );
        assert_eq!(store.current_bytes, 4096);
        store.assert_invariants();

        store.clear_all();
        assert_eq!(store.current_bytes, 0);
        assert!(store.current_generation(7) > g0);
        store.assert_invariants();

        // Stale pre-clear generation insert must be ignored
        store.insert(
            CacheBlockKey {
                file_id: 7,
                generation: g0,
                start_offset: 0,
                is_full: true,
            },
            Arc::new(vec![2u8; 4096]),
        );
        assert_eq!(store.current_bytes, 0);
        store.assert_invariants();
    }

    #[test]
    fn l1_plus_l2_persistent_ssd_cache_serves_cold_remount_with_zero_remote_reads() {
        use crate::disk_cache::{
            DiskBlockCache, DiskCacheCipherMode, DiskCacheConfig, DiskCacheMasterKey,
            DiskCachePreset,
        };

        let tmp = std::env::temp_dir().join(format!(
            "velomount_l1_l2_e2e_{}",
            winfsp_dl::now_filetime()
        ));
        let backing = tmp.join("remote");
        let cache_dir = tmp.join("ssd_cache");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&backing).unwrap();

        let chunk_sz = 256 * 1024;
        let sub_sz = 64 * 1024;
        let file_len = 4 * chunk_sz; // 1 MiB
        let payload: Vec<u8> = (0..file_len)
            .map(|i: usize| ((i.wrapping_mul(17) + 9) % 251) as u8)
            .collect();
        fs::write(backing.join("project.mov"), &payload).unwrap();

        let master_key = DiskCacheMasterKey::generate_random().unwrap();
        let l2_cfg = DiskCacheConfig {
            cache_dir: cache_dir.clone(),
            max_bytes: 32 * 1024 * 1024,
            full_block_size: chunk_sz,
            sub_block_size: sub_sz,
            sub_zone_percent: 20,
            preset: DiskCachePreset::Performance,
            cipher_mode: DiskCacheCipherMode::Auto,
            master_key: Some(master_key),
            min_free_space_ratio: 0.0,
            min_free_space_bytes: 0,
            slab_max_bytes: 16 * 1024 * 1024,
            ..DiskCacheConfig::default()
        };
        let fp_v1 = ContentFingerprint::new(file_len as u64, 123_456_789, Some("\"etag-1\""));

        // Session 1: Cold read warms up encrypted L2 SSD cache
        {
            let l2 = DiskBlockCache::open_resilient(l2_cfg.clone()).unwrap();
            let local = LocalBackend::new(&backing, WriteStrategy::DirectRandomWrite).unwrap();
            let backend = Arc::new(InstrumentedBackend::new(local, Duration::ZERO, Duration::ZERO));
            let sem = Arc::new(IoSemaphore::new(4));
            let cc = ChunkCache::new(
                backend.clone(),
                sem,
                ChunkCacheConfig {
                    chunk_size: chunk_sz,
                    sub_chunk_size: sub_sz,
                    max_cache_bytes: 2 * chunk_sz,
                    read_ahead_chunks: 0,
                    prefetch_workers: 0,
                    disk_cache: Some(l2.clone()),
                    disk_cache_namespace: String::from("prof-1"),
                    ..ChunkCacheConfig::default()
                },
            );

            let tracker = SeqReadTracker::new();
            let mut got = Vec::with_capacity(file_len);
            let mut pos = 0usize;
            while pos < file_len {
                let mut buf = vec![0u8; chunk_sz];
                let n = cc
                    .read_at_fingerprinted(
                        10,
                        "/project.mov",
                        file_len as u64,
                        Some(fp_v1),
                        pos as u64,
                        &mut buf,
                        &tracker,
                    )
                    .unwrap();
                got.extend_from_slice(&buf[..n]);
                pos += n;
            }
            assert_eq!(got, payload);
            assert_eq!(backend.read_calls.load(Ordering::SeqCst), 4);
            l2.flush_blocking();
            drop(cc);
            l2.shutdown();
        }

        // Session 2: Brand-new cold L1 RAM + reopened encrypted L2 SSD -> ZERO remote read calls!
        {
            let l2 = DiskBlockCache::open_resilient(l2_cfg.clone()).unwrap();
            let local = LocalBackend::new(&backing, WriteStrategy::DirectRandomWrite).unwrap();
            let backend = Arc::new(InstrumentedBackend::new(local, Duration::ZERO, Duration::ZERO));
            let sem = Arc::new(IoSemaphore::new(4));
            let cc = ChunkCache::new(
                backend.clone(),
                sem,
                ChunkCacheConfig {
                    chunk_size: chunk_sz,
                    sub_chunk_size: sub_sz,
                    max_cache_bytes: 2 * chunk_sz,
                    read_ahead_chunks: 0,
                    prefetch_workers: 0,
                    disk_cache: Some(l2.clone()),
                    disk_cache_namespace: String::from("prof-1"),
                    ..ChunkCacheConfig::default()
                },
            );

            // Both cold random sub-chunk seeks (sliced from persisted full blocks!) AND sequential
            // full reads must hit L2 SSD with 0 remote RPCs!
            let random_tracker = SeqReadTracker::new();
            let mut sniff = vec![0u8; 8192];
            let n_sniff = cc
                .read_at_fingerprinted(
                    10,
                    "/project.mov",
                    file_len as u64,
                    Some(fp_v1),
                    3 * chunk_sz as u64 + 12_345,
                    &mut sniff,
                    &random_tracker,
                )
                .unwrap();
            assert_eq!(n_sniff, 8192);
            assert_eq!(
                &sniff[..],
                &payload[3 * chunk_sz + 12_345..3 * chunk_sz + 12_345 + 8192]
            );
            assert_eq!(
                backend.read_calls.load(Ordering::SeqCst),
                0,
                "random sub-chunk seek must hit persisted covering full block on L2 SSD"
            );

            let seq_tracker = SeqReadTracker::new();
            let mut got = Vec::with_capacity(file_len);
            let mut pos = 0usize;
            while pos < file_len {
                let mut buf = vec![0u8; chunk_sz];
                let n = cc
                    .read_at_fingerprinted(
                        10,
                        "/project.mov",
                        file_len as u64,
                        Some(fp_v1),
                        pos as u64,
                        &mut buf,
                        &seq_tracker,
                    )
                    .unwrap();
                got.extend_from_slice(&buf[..n]);
                pos += n;
            }
            assert_eq!(got, payload);
            assert_eq!(
                backend.read_calls.load(Ordering::SeqCst),
                0,
                "cold remount full read must serve 100% from L2 SSD with 0 remote RPCs"
            );
            assert!(cc.l2_hit_count() >= 5);

            // Changed ETag/mtime on remote server must immediately bypass stale L2 entries
            let fp_v2 = ContentFingerprint::new(file_len as u64, 999_999_999, Some("\"etag-2\""));
            let mut fresh = vec![0u8; 4096];
            let _ = cc
                .read_at_fingerprinted(
                    10,
                    "/project.mov",
                    file_len as u64,
                    Some(fp_v2),
                    0,
                    &mut fresh,
                    &SeqReadTracker::new(),
                )
                .unwrap();
            assert_eq!(backend.read_calls.load(Ordering::SeqCst), 1);

            drop(cc);
            l2.shutdown();
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn l1_s3_fifo_scan_resistance_protects_hot_ram_blocks_from_giant_scan() {
        let chunk_sz = 64 * 1024;
        // 16 chunks (1 MiB) RAM budget -> Small ~2 chunks, Main ~14 chunks
        let mut store = S3FifoStore::new(chunk_sz, 16 * chunk_sz);

        // 1. Warm 8 hot blocks and access each twice so freq > 0 promotes them into Main
        let mut hot_keys = Vec::new();
        for i in 0..8u64 {
            let g = store.current_generation(i + 1);
            let k = CacheBlockKey {
                file_id: i + 1,
                generation: g,
                start_offset: 0,
                is_full: true,
            };
            assert!(store.insert(k, Arc::new(vec![(i as u8) + 1; chunk_sz])));
            assert!(store.get(&k).is_some());
            assert!(store.get(&k).is_some());
            hot_keys.push(k);
            store.assert_invariants();
        }

        // 2. Blast a 1-shot sequential scan of 48 unique blocks (3x total L1 RAM capacity!)
        for i in 100..148u64 {
            let g = store.current_generation(i);
            let k = CacheBlockKey {
                file_id: i,
                generation: g,
                start_offset: 0,
                is_full: true,
            };
            assert!(store.insert(k, Arc::new(vec![0xEE; chunk_sz])));
            store.assert_invariants();
        }

        // 3. Under Naive LRU, 0/8 hot blocks would survive a 3x scan; S3-FIFO protects them!
        let survived = hot_keys.iter().filter(|k| store.contains(k)).count();
        assert!(
            survived >= 7,
            "L1 S3-FIFO must protect hot Main blocks from 1-shot giant scan (survived={survived}/8)"
        );
    }
}
