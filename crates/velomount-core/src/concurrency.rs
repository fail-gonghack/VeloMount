// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Timeout-aware concurrency semaphore preventing Windows Explorer thumbnail storms
//! from saturating remote connections or starving metadata lookups.

use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::backend::{BackendError, BackendResult};

/// Counting semaphore built solely on `std::sync` (`#![forbid(unsafe_code)]`).
pub struct IoSemaphore {
    max_permits: usize,
    available: Mutex<usize>,
    cvar: Condvar,
}

/// RAII permit releasing one slot back to `IoSemaphore` on drop.
pub struct SemaphorePermit<'a> {
    sem: &'a IoSemaphore,
}

impl IoSemaphore {
    /// Creates a new semaphore allowing at most `max_permits` (clamped to `>= 1`) concurrent holders.
    pub fn new(max_permits: usize) -> Self {
        let max_permits = max_permits.max(1);
        Self {
            max_permits,
            available: Mutex::new(max_permits),
            cvar: Condvar::new(),
        }
    }

    #[inline]
    pub const fn max_permits(&self) -> usize {
        self.max_permits
    }

    pub fn available_permits(&self) -> usize {
        *self.available.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Non-blocking attempt to acquire a permit (used by low-priority prefetch hints).
    pub fn try_acquire(&self) -> Option<SemaphorePermit<'_>> {
        let mut avail = self.available.lock().unwrap_or_else(|e| e.into_inner());
        if *avail > 0 {
            *avail -= 1;
            Some(SemaphorePermit { sem: self })
        } else {
            None
        }
    }

    /// Acquires a permit, waiting at most `timeout` before returning `BackendError::Timeout`.
    pub fn acquire_timeout(&self, timeout: Duration) -> BackendResult<SemaphorePermit<'_>> {
        let deadline = Instant::now() + timeout;
        let mut avail = self.available.lock().unwrap_or_else(|e| e.into_inner());

        while *avail == 0 {
            let now = Instant::now();
            if now >= deadline {
                return Err(BackendError::Timeout);
            }
            let remaining = deadline.duration_since(now);
            let (guard, wait_res) = self
                .cvar
                .wait_timeout(avail, remaining)
                .unwrap_or_else(|e| e.into_inner());
            avail = guard;
            if wait_res.timed_out() && *avail == 0 {
                return Err(BackendError::Timeout);
            }
        }

        *avail -= 1;
        Ok(SemaphorePermit { sem: self })
    }
}

impl Drop for SemaphorePermit<'_> {
    fn drop(&mut self) {
        let mut avail = self.sem.available.lock().unwrap_or_else(|e| e.into_inner());
        *avail += 1;
        self.sem.cvar.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn enforces_concurrency_cap_and_timeout() {
        let sem = Arc::new(IoSemaphore::new(3));
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..16 {
            let s = sem.clone();
            let a = active.clone();
            let p = peak.clone();
            handles.push(std::thread::spawn(move || {
                let _permit = s.acquire_timeout(Duration::from_secs(5)).unwrap();
                let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
                p.fetch_max(cur, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(15));
                a.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for h in handles {
            h.join().unwrap();
        }

        assert!(peak.load(Ordering::SeqCst) <= 3);
        assert_eq!(sem.available_permits(), 3);

        // Hold all 3 permits and verify the 4th times out cleanly
        let _p1 = sem.acquire_timeout(Duration::from_millis(50)).unwrap();
        let _p2 = sem.acquire_timeout(Duration::from_millis(50)).unwrap();
        let _p3 = sem.acquire_timeout(Duration::from_millis(50)).unwrap();
        assert_eq!(
            sem.acquire_timeout(Duration::from_millis(20)).err(),
            Some(BackendError::Timeout)
        );
    }
}
