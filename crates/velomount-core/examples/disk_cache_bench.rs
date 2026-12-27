// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Reproducible L1+L2 SSD Block Cache benchmark suite comparing:
//! 1. 3-Tier S3-FIFO Admission Presets (`Performance`, `Balanced`, `Endurance`) vs Naive LRU
//!    on a realistic mixed workload (hot working set + giant 3x sequential scan + repeat reads).
//! 2. Honest Cold Physical SSD (`FILE_FLAG_NO_BUFFERING` Direct I/O) vs Buffered OS Page-Cache I/O
//!    across encryption modes (`Off`, `AES-256-GCM`, `ChaCha20-Poly1305`) using the zero-copy
//!    `VMCBLK02` trailer format.
//! 3. Parallel Multi-Worker L2 Writer scaling (`1T` vs `2T` vs `4T`) under encrypted `AES-256-GCM`
//!    sustained ingest (both Buffered and Honest Direct I/O + Write-Through).
//! 4. L1 RAM `ChunkCache` (`S3-FIFO`) vs Naive LRU scan resistance under a 3x RAM sequential scan.
//!
//! Usage:
//!   cargo run --release -p velomount-core --example disk_cache_bench
//!   cargo run --release -p velomount-core --example disk_cache_bench -- --cache-dir E:\VeloBench

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use velomount_core::{
    cpu_supports_aes_ni, ChunkCache, ChunkCacheConfig, ContentFingerprint, DiskBlockCache,
    DiskCacheCipherMode, DiskCacheConfig, DiskCacheMasterKey, DiskCachePreset, InstrumentedBackend,
    IoSemaphore, LocalBackend, SeqReadTracker, WriteStrategy,
};

struct NaiveLruSim {
    cap: usize,
    order: VecDeque<u64>,
    map: HashMap<u64, ()>,
    hits: u64,
    misses: u64,
    writes: u64,
}

impl NaiveLruSim {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            order: VecDeque::new(),
            map: HashMap::new(),
            hits: 0,
            misses: 0,
            writes: 0,
        }
    }

    fn access(&mut self, id: u64) -> bool {
        if self.map.contains_key(&id) {
            self.hits += 1;
            if let Some(pos) = self.order.iter().position(|&x| x == id) {
                self.order.remove(pos);
            }
            self.order.push_back(id);
            true
        } else {
            self.misses += 1;
            self.writes += 1;
            if self.order.len() >= self.cap {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
            self.order.push_back(id);
            self.map.insert(id, ());
            false
        }
    }
}

fn bench_presets(base_dir: &Path) {
    println!("=============================================================================");
    println!(" [1/4] 3-Tier L2 S3-FIFO Admission Presets vs Naive LRU (Hot + 3x Scan)");
    println!("=============================================================================");
    let block_sz = 1024 * 1024; // 1 MiB blocks
    let cap_bytes = 33 * 1024 * 1024; // ~32 slots
    let fp = ContentFingerprint::new(block_sz as u64, 1_700_000_000, Some("\"bench\""));
    let payload = Arc::new(vec![0xA5u8; block_sz]);

    let mut trace: Vec<(u64, &'static str)> = Vec::new();
    for _pass in 0..2 {
        for i in 0..12u64 {
            trace.push((i, "hot"));
        }
    }
    for i in 100..196u64 {
        trace.push((i, "scan"));
    }
    for _pass in 0..3 {
        for i in 0..12u64 {
            trace.push((i, "hot_post"));
        }
    }
    for _pass in 0..2 {
        for i in 12..24u64 {
            trace.push((i, "warm_post"));
        }
    }

    let mut lru = NaiveLruSim::new(32);
    let mut lru_hot_post_hits = 0u64;
    let mut lru_hot_post_total = 0u64;
    for &(id, tag) in &trace {
        let hit = lru.access(id);
        if tag == "hot_post" {
            lru_hot_post_total += 1;
            if hit {
                lru_hot_post_hits += 1;
            }
        }
    }
    let lru_hit_pct = (lru.hits as f64) * 100.0 / (trace.len() as f64);
    let lru_surv_pct = (lru_hot_post_hits as f64) * 100.0 / (lru_hot_post_total as f64);
    println!(
        "{:<18} | {:>9} | {:>13} | {:>12} | {:>10}",
        "Policy", "Hit Rate", "Post-Scan Hot", "SSD Written", "TBW Saved"
    );
    println!("{}", "-".repeat(75));
    let baseline_tbw_mib = lru.writes as f64;
    println!(
        "{:<18} | {:>8.1}% | {:>12.1}% | {:>9.1} MiB | {:>9.1}%",
        "Naive LRU (ref)", lru_hit_pct, lru_surv_pct, baseline_tbw_mib, 0.0
    );

    for (label, preset) in [
        ("Performance", DiskCachePreset::Performance),
        ("Balanced", DiskCachePreset::Balanced),
        ("Endurance (2-Hit)", DiskCachePreset::Endurance),
    ] {
        let dir = base_dir.join(format!("preset_{preset:?}"));
        let _ = fs::remove_dir_all(&dir);
        let cfg = DiskCacheConfig {
            cache_dir: dir.clone(),
            max_bytes: cap_bytes,
            full_block_size: block_sz,
            sub_block_size: 0,
            sub_zone_percent: 0,
            preset,
            balanced_write_limit_mib_per_sec: 40,
            cipher_mode: DiskCacheCipherMode::Off,
            writer_threads: 1,
            min_free_space_ratio: 0.0,
            min_free_space_bytes: 0,
            slab_max_bytes: 64 * 1024 * 1024,
            ..DiskCacheConfig::default()
        };
        let cache = DiskBlockCache::open_resilient(cfg).unwrap();
        let mut hits = 0u64;
        let mut hot_post_hits = 0u64;
        let mut hot_post_total = 0u64;

        for &(id, tag) in &trace {
            let key = cache.block_key("bench", &format!("/file_{id}.bin"), fp, 0, true);
            let hit = cache.get_by_key(&key, true).is_some();
            if hit {
                hits += 1;
            } else {
                cache.put_blocking_by_key(key, true, payload.clone());
            }
            if tag == "hot_post" {
                hot_post_total += 1;
                if hit {
                    hot_post_hits += 1;
                }
            }
            if tag == "scan" && preset == DiskCachePreset::Balanced {
                std::thread::sleep(Duration::from_millis(8));
            }
        }
        let st = cache.stats();
        let hit_pct = (hits as f64) * 100.0 / (trace.len() as f64);
        let surv_pct = (hot_post_hits as f64) * 100.0 / (hot_post_total as f64);
        let tbw_mib = (st.bytes_written_to_ssd as f64) / (1024.0 * 1024.0);
        let saved_pct = ((baseline_tbw_mib - tbw_mib) / baseline_tbw_mib * 100.0).max(0.0);
        println!(
            "{:<18} | {:>8.1}% | {:>12.1}% | {:>9.1} MiB | {:>9.1}%",
            label, hit_pct, surv_pct, tbw_mib, saved_pct
        );

        cache.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
    println!();
}

fn bench_buffered_vs_direct_io(base_dir: &Path) {
    println!("=============================================================================");
    println!(
        " [2/4] Buffered (OS RAM) vs Direct I/O (Honest Cold SSD) | CPU AES-NI: {}",
        if cpu_supports_aes_ni() { "YES" } else { "NO" }
    );
    println!("=============================================================================");
    println!(
        " * Direct I/O uses FILE_FLAG_NO_BUFFERING (+ WRITE_THROUGH on writes) and");
    println!(
        "   reopens the cache cold before reads — ZERO Windows Standby RAM cheating!");
    println!(
        "{:<24} | {:>11} | {:>11} | {:>11} | {:>10}",
        "Mode / Cipher", "4M Write", "1T 4M Read", "4T 4M Read", "256K p50"
    );
    println!("{}", "-".repeat(79));

    let full_sz = 4 * 1024 * 1024; // 4 MiB
    let sub_sz = 256 * 1024; // 256 KiB
    let full_count = 48usize; // 192 MiB dataset
    let sub_count = 64usize; // 16 MiB random-seek blocks
    let full_payload = Arc::new(
        (0..full_sz)
            .map(|i: usize| ((i.wrapping_mul(31) + 7) & 0xFF) as u8)
            .collect::<Vec<u8>>(),
    );
    let sub_payload = Arc::new(
        (0..sub_sz)
            .map(|i: usize| ((i.wrapping_mul(13) + 5) & 0xFF) as u8)
            .collect::<Vec<u8>>(),
    );
    let fp_full = ContentFingerprint::new((full_sz * full_count) as u64, 1_700_000_000, None);
    let fp_sub = ContentFingerprint::new((sub_sz * sub_count) as u64, 1_700_000_000, None);
    let master_key = DiskCacheMasterKey::generate_random().unwrap();

    for (io_label, direct_io, write_through) in [
        ("Buffered", false, false),
        ("DirectIO", true, true),
    ] {
        for (cipher_label, mode) in [
            ("Off (Plain)", DiskCacheCipherMode::Off),
            ("AES-256-GCM", DiskCacheCipherMode::Aes256Gcm),
            ("ChaCha20", DiskCacheCipherMode::ChaCha20Poly1305),
        ] {
            let dir = base_dir.join(format!("io_{io_label}_{mode:?}"));
            let _ = fs::remove_dir_all(&dir);
            let cfg = DiskCacheConfig {
                cache_dir: dir.clone(),
                max_bytes: 320 * 1024 * 1024,
                full_block_size: full_sz,
                sub_block_size: sub_sz,
                sub_zone_percent: 15,
                preset: DiskCachePreset::Performance,
                cipher_mode: mode,
                master_key: if mode == DiskCacheCipherMode::Off {
                    None
                } else {
                    Some(master_key.clone())
                },
                writer_threads: 4,
                writer_queue_capacity: 64,
                direct_io,
                write_through,
                min_free_space_ratio: 0.0,
                min_free_space_bytes: 0,
                slab_max_bytes: 256 * 1024 * 1024,
                ..DiskCacheConfig::default()
            };

            let mut full_keys = Vec::with_capacity(full_count);
            let mut sub_keys = Vec::with_capacity(sub_count);

            // 1. Write 192 MiB using parallel writer pool + single flush
            let write_mib_s = {
                let cache = DiskBlockCache::open_resilient(cfg.clone()).unwrap();
                let t_write = Instant::now();
                for i in 0..full_count {
                    let k = cache.block_key("bench", "/big.mkv", fp_full, (i * full_sz) as u64, true);
                    cache.put_backpressure_by_key(k, true, full_payload.clone());
                    full_keys.push(k);
                }
                cache.flush_blocking();
                let elapsed = t_write.elapsed().as_secs_f64();

                for i in 0..sub_count {
                    let k = cache.block_key("bench", "/seek.mov", fp_sub, (i * sub_sz) as u64, false);
                    cache.put_backpressure_by_key(k, false, sub_payload.clone());
                    sub_keys.push(k);
                }
                cache.flush_blocking();
                cache.shutdown();
                ((full_count * full_sz) as f64 / (1024.0 * 1024.0)) / elapsed
            };

            // Reopen cold so handles start completely fresh
            let cache = DiskBlockCache::open_resilient(cfg).unwrap();

            // 2. Single-thread 4 MiB sequential read (2 passes = 384 MiB)
            let t_read = Instant::now();
            let mut total_bytes = 0usize;
            for _ in 0..2 {
                for k in &full_keys {
                    let b = cache.get_by_key(k, true).expect("must hit L2");
                    total_bytes += b.len();
                }
            }
            let read_mib_s =
                (total_bytes as f64 / (1024.0 * 1024.0)) / t_read.elapsed().as_secs_f64();

            // 3. 4-thread lock-free parallel read (4 x 192 MiB = 768 MiB)
            let t_par = Instant::now();
            let mut handles = Vec::new();
            for tid in 0..4usize {
                let c = cache.clone();
                let ks = full_keys.clone();
                handles.push(std::thread::spawn(move || {
                    let mut sum = 0usize;
                    for i in 0..ks.len() {
                        let idx = (i + tid * 11) % ks.len();
                        let b = c.get_by_key(&ks[idx], true).expect("must hit L2");
                        sum += b.len();
                    }
                    sum
                }));
            }
            let par_bytes: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
            let par_mib_s = (par_bytes as f64 / (1024.0 * 1024.0)) / t_par.elapsed().as_secs_f64();

            // 4. Random 256 KiB sub-chunk latency (p50)
            let mut lat_ms = Vec::with_capacity(sub_count);
            for i in 0..sub_count {
                let idx = (i * 19 + 3) % sub_count;
                let t0 = Instant::now();
                let b = cache.get_by_key(&sub_keys[idx], false).expect("sub hit");
                assert_eq!(b.len(), sub_sz);
                lat_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            lat_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
            let p50_ms = lat_ms[lat_ms.len() / 2];

            println!(
                "{:<24} | {:>7.1} M/s | {:>7.1} M/s | {:>7.1} M/s | {:>7.3} ms",
                format!("{io_label} / {cipher_label}"),
                write_mib_s,
                read_mib_s,
                par_mib_s,
                p50_ms
            );

            cache.shutdown();
            let _ = fs::remove_dir_all(&dir);
        }
        if !direct_io {
            println!("{}", "-".repeat(79));
        }
    }
    println!();
}

fn bench_writer_scaling(base_dir: &Path) {
    println!("=============================================================================");
    println!(" [3/4] Multi-Worker L2 Writer Scaling (AES-256-GCM, 256 MiB Ingest)");
    println!("=============================================================================");
    println!(
        "{:<16} | {:>18} | {:>22}",
        "Writer Threads", "Buffered (OS WB)", "Direct I/O + WriteThru"
    );
    println!("{}", "-".repeat(64));

    let full_sz = 4 * 1024 * 1024;
    let count = 64usize; // 256 MiB
    let payload = Arc::new(vec![0x5Au8; full_sz]);
    let fp = ContentFingerprint::new((full_sz * count) as u64, 1_700_000_000, None);
    let master_key = DiskCacheMasterKey::generate_random().unwrap();

    for threads in [1usize, 2, 4] {
        let mut results = [0.0f64; 2];
        for (idx, (dio, wt)) in [(false, false), (true, true)].into_iter().enumerate() {
            let dir = base_dir.join(format!("wscale_{threads}t_{idx}"));
            let _ = fs::remove_dir_all(&dir);
            let cfg = DiskCacheConfig {
                cache_dir: dir.clone(),
                max_bytes: 320 * 1024 * 1024,
                full_block_size: full_sz,
                sub_block_size: 0,
                sub_zone_percent: 0,
                preset: DiskCachePreset::Performance,
                cipher_mode: DiskCacheCipherMode::Aes256Gcm,
                master_key: Some(master_key.clone()),
                writer_threads: threads,
                writer_queue_capacity: 64,
                direct_io: dio,
                write_through: wt,
                min_free_space_ratio: 0.0,
                min_free_space_bytes: 0,
                slab_max_bytes: 256 * 1024 * 1024,
                ..DiskCacheConfig::default()
            };
            let cache = DiskBlockCache::open_resilient(cfg).unwrap();
            let t0 = Instant::now();
            for i in 0..count {
                let k = cache.block_key("ws", "/stream.mkv", fp, (i * full_sz) as u64, true);
                cache.put_backpressure_by_key(k, true, payload.clone());
            }
            cache.flush_blocking();
            let elapsed = t0.elapsed().as_secs_f64();
            results[idx] = ((count * full_sz) as f64 / (1024.0 * 1024.0)) / elapsed;
            cache.shutdown();
            let _ = fs::remove_dir_all(&dir);
        }
        println!(
            "{:<16} | {:>12.1} MiB/s | {:>16.1} MiB/s",
            format!("{threads} thread(s)"),
            results[0],
            results[1]
        );
    }
    println!();
}

fn bench_l1_s3_fifo(base_dir: &Path) {
    println!("=============================================================================");
    println!(" [4/4] L1 RAM ChunkCache Scan Resistance (Naive LRU vs VeloMount S3-FIFO)");
    println!("=============================================================================");
    // 16-chunk RAM budget (16 * 64 KiB = 1 MiB):
    // - Warm 8 hot files (2 reads each)
    // - Blast 48 unique 1-shot scan files (3x RAM capacity)
    // - Re-read the 8 hot files 2x each -> measure how many remote reads are saved!
    let chunk_sz = 64 * 1024;
    let tmp = base_dir.join("l1_s3fifo_files");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let hot_files = 8usize;
    let scan_files = 48usize;
    let buf_data = vec![0x7Eu8; chunk_sz];
    for i in 0..hot_files {
        fs::write(tmp.join(format!("hot_{i}.bin")), &buf_data).unwrap();
    }
    for i in 0..scan_files {
        fs::write(tmp.join(format!("scan_{i}.bin")), &buf_data).unwrap();
    }

    // Naive LRU reference (16 blocks)
    let mut lru = NaiveLruSim::new(16);
    for _ in 0..2 {
        for i in 0..hot_files as u64 {
            lru.access(i);
        }
    }
    for i in 100..(100 + scan_files as u64) {
        lru.access(i);
    }
    let mut lru_post_hits = 0usize;
    let mut lru_post_total = 0usize;
    for _ in 0..2 {
        for i in 0..hot_files as u64 {
            lru_post_total += 1;
            if lru.access(i) {
                lru_post_hits += 1;
            }
        }
    }

    // Real VeloMount L1 ChunkCache (S3-FIFO)
    let local = LocalBackend::new(&tmp, WriteStrategy::DirectRandomWrite).unwrap();
    let backend = Arc::new(InstrumentedBackend::new(local, Duration::ZERO, Duration::ZERO));
    let sem = Arc::new(IoSemaphore::new(4));
    let cc = ChunkCache::new(
        backend.clone(),
        sem,
        ChunkCacheConfig {
            chunk_size: chunk_sz,
            sub_chunk_size: chunk_sz,
            max_cache_bytes: 16 * chunk_sz,
            read_ahead_chunks: 0,
            prefetch_workers: 0,
            ..ChunkCacheConfig::default()
        },
    );

    let mut dst = vec![0u8; chunk_sz];
    for _ in 0..2 {
        for i in 0..hot_files {
            let t = SeqReadTracker::new();
            let _ = cc
                .read_at(
                    (i + 1) as u64,
                    &format!("/hot_{i}.bin"),
                    chunk_sz as u64,
                    0,
                    &mut dst,
                    &t,
                )
                .unwrap();
        }
    }
    for i in 0..scan_files {
        let t = SeqReadTracker::new();
        let _ = cc
            .read_at(
                (100 + i) as u64,
                &format!("/scan_{i}.bin"),
                chunk_sz as u64,
                0,
                &mut dst,
                &t,
            )
            .unwrap();
    }
    let reads_before_post = backend.read_calls.load(Ordering::SeqCst);
    for _ in 0..2 {
        for i in 0..hot_files {
            let t = SeqReadTracker::new();
            let _ = cc
                .read_at(
                    (i + 1) as u64,
                    &format!("/hot_{i}.bin"),
                    chunk_sz as u64,
                    0,
                    &mut dst,
                    &t,
                )
                .unwrap();
        }
    }
    let s3_post_misses = backend.read_calls.load(Ordering::SeqCst) - reads_before_post;
    let s3_post_hits = lru_post_total.saturating_sub(s3_post_misses);

    println!(
        "{:<24} | {:>16} | {:>16}",
        "L1 RAM Policy", "Post-Scan Hits", "Post-Scan Misses"
    );
    println!("{}", "-".repeat(62));
    println!(
        "{:<24} | {:>9}/{} ({:>4.0}%) | {:>16}",
        "Naive LRU (old)",
        lru_post_hits,
        lru_post_total,
        (lru_post_hits as f64) * 100.0 / (lru_post_total as f64),
        lru_post_total - lru_post_hits
    );
    println!(
        "{:<24} | {:>9}/{} ({:>4.0}%) | {:>16}",
        "VeloMount S3-FIFO (new)",
        s3_post_hits,
        lru_post_total,
        (s3_post_hits as f64) * 100.0 / (lru_post_total as f64),
        s3_post_misses
    );
    println!();

    drop(cc);
    let _ = fs::remove_dir_all(&tmp);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let custom_dir = args
        .windows(2)
        .find(|w| w[0] == "--cache-dir")
        .map(|w| PathBuf::from(&w[1]));

    let base_dir = custom_dir.unwrap_or_else(|| {
        std::env::temp_dir().join(format!("velomount_l2_bench_{}", std::process::id()))
    });
    fs::create_dir_all(&base_dir).expect("failed creating benchmark directory");
    println!("Benchmark cache directory: {}", base_dir.display());
    println!();

    bench_presets(&base_dir);
    bench_buffered_vs_direct_io(&base_dir);
    bench_writer_scaling(&base_dir);
    bench_l1_s3_fifo(&base_dir);

    let _ = fs::remove_dir_all(&base_dir);
}
