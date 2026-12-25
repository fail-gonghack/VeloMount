// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Raw `SSH_FXP_READ` multi-pipelining engine built directly over `russh_sftp::client::RawSftpSession`.
//!
//! Key properties:
//! - Issues up to `max_inflight` concurrent `SSH_FXP_READ` packets strictly within
//!   `[base_offset, base_offset + want_len)` (zero speculative over-read waste past chunk boundaries).
//! - Handles arbitrary server short-read caps (e.g. 32 KiB / 64 KiB) with exact in-place gap
//!   re-requesting and automatic server-cap learning (never mis-shrinking on small-file EOFs).
//! - Enforces strict security bounds checks against malicious oversized server `SSH_FXP_DATA` replies.
//! - Applies a per-progress stall timeout so slow steady transfers succeed while half-open/stalled
//!   TCP sockets are detected and discarded promptly.

use std::collections::VecDeque;
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use russh_sftp::client::error::Error as SftpErr;
use russh_sftp::client::rawsession::SftpResult;
use russh_sftp::client::RawSftpSession;
use russh_sftp::protocol::{Data, SftpHandle, StatusCode};

use crate::backend::BackendError;

use super::map_sftp_err;

/// Categorized error from a pipelined read, distinguishing reusable SFTP protocol status errors
/// from fatal transport/timeout/security errors that require immediate session discard.
#[derive(Debug)]
pub(crate) enum PipelineReadError {
    /// Server returned an application-level SFTP status error (e.g. `PermissionDenied`);
    /// the underlying SSH/SFTP session remains healthy.
    Reusable(BackendError),
    /// Transport disconnect, timeout/stall, or protocol violation; the caller MUST immediately
    /// discard this TCP/SSH session and reconnect.
    Transport(BackendError),
}

struct InflightRead {
    offset: u64,
    req_len: u32,
    fut: Pin<Box<dyn Future<Output = SftpResult<Data>> + Send>>,
}

struct CompletedRead {
    offset: u64,
    req_len: u32,
    result: SftpResult<Data>,
}

/// Polls all in-flight `SSH_FXP_READ` futures once (immediately transmitting any newly queued
/// packets onto the SFTP write stream) and returns every reply that is ready in this wake cycle.
async fn poll_ready_batch(inflight: &mut Vec<InflightRead>) -> Vec<CompletedRead> {
    poll_fn(|cx| {
        let mut ready = Vec::new();
        let mut i = 0;
        while i < inflight.len() {
            match inflight[i].fut.as_mut().poll(cx) {
                Poll::Ready(result) => {
                    let done = inflight.swap_remove(i);
                    ready.push(CompletedRead {
                        offset: done.offset,
                        req_len: done.req_len,
                        result,
                    });
                }
                Poll::Pending => {
                    i += 1;
                }
            }
        }
        if ready.is_empty() {
            Poll::Pending
        } else {
            Poll::Ready(ready)
        }
    })
    .await
}

/// Executes a bounded, multi-pipelined raw `SSH_FXP_READ` directly into caller buffer `out`
/// covering `[base_offset, base_offset + out.len())` with zero intermediate buffer allocation.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn pipelined_read_range(
    raw: &Arc<RawSftpSession>,
    handle: &SftpHandle,
    base_offset: u64,
    out: &mut [u8],
    initial_pkt_len: u32,
    learned_pkt_len: &AtomicU32,
    max_inflight: usize,
    stall_timeout: Duration,
    handle_proven_large: bool,
) -> Result<usize, PipelineReadError> {
    let want_len = out.len();
    if want_len == 0 {
        return Ok(0);
    }

    let safe_initial = initial_pkt_len.max(1);
    let cached = learned_pkt_len.load(Ordering::Relaxed);
    let mut pkt_len = if cached > 0 {
        cached.min(safe_initial).max(1)
    } else {
        safe_initial
    };

    let max_depth = max_inflight.clamp(1, 128);
    // Start with up to 32 packets on the first chunk (covers a full 4 MiB chunk in 1 RTT wave on
    // OpenSSH 9+ 255 KiB packets while bounding excess EOF probes if a direct caller over-sizes buf).
    let mut cur_window = if handle_proven_large {
        max_depth
    } else {
        max_depth.min(32)
    };

    let end_offset = base_offset.saturating_add(want_len as u64);
    let mut next_offset = base_offset;
    let mut eof_offset = end_offset;
    let mut highest_written_end = base_offset;

    let mut gap_queue: VecDeque<(u64, u32)> = VecDeque::new();
    let mut inflight: Vec<InflightRead> = Vec::with_capacity(max_depth);
    // Track `(gap_offset, actual_len)` for short reads; only shrink `learned_pkt_len` once
    // data is proven to exist strictly past `gap_offset` (distinguishing server caps from EOF).
    let mut short_candidates: Vec<(u64, u32)> = Vec::new();

    loop {
        // Drop any queued gaps now known to be at or past EOF.
        gap_queue.retain(|(off, _)| *off < eof_offset);

        // Fill pipeline up to `cur_window` (prioritizing gap recovery first).
        while inflight.len() < cur_window {
            let next_req: Option<(u64, u32)> = if let Some((gap_off, gap_len)) = gap_queue.pop_front()
            {
                if gap_off >= eof_offset || gap_len == 0 {
                    continue;
                }
                let capped = gap_len
                    .min(pkt_len)
                    .min((eof_offset - gap_off).min(u32::MAX as u64) as u32);
                if capped == 0 {
                    continue;
                }
                let rem = gap_len - capped;
                if rem > 0 && gap_off.saturating_add(u64::from(capped)) < eof_offset {
                    gap_queue.push_front((gap_off + u64::from(capped), rem));
                }
                Some((gap_off, capped))
            } else if next_offset < eof_offset {
                let rem = eof_offset - next_offset;
                let len = rem.min(u64::from(pkt_len)) as u32;
                let off = next_offset;
                next_offset = next_offset.saturating_add(u64::from(len));
                Some((off, len))
            } else {
                None
            };

            let Some((off, len)) = next_req else {
                break;
            };

            let raw_clone = raw.clone();
            let handle_clone = handle.clone();
            let fut = Box::pin(async move { raw_clone.read(handle_clone, off, len).await });
            inflight.push(InflightRead {
                offset: off,
                req_len: len,
                fut,
            });
        }

        // Check completion: if no queued gaps, no unissued bytes below EOF, and no in-flight
        // request below `eof_offset`, we are completely done (dropping any past-EOF requests).
        if gap_queue.is_empty()
            && next_offset >= eof_offset
            && inflight.iter().all(|r| r.offset >= eof_offset)
        {
            break;
        }

        let batch = tokio::time::timeout(stall_timeout, poll_ready_batch(&mut inflight))
            .await
            .map_err(|_| PipelineReadError::Transport(BackendError::Timeout))?;

        for done in batch {
            match done.result {
                Ok(data_pkt) => {
                    let bytes = data_pkt.data;
                    let actual = bytes.len();

                    // Security defense: never trust a remote server to obey `req_len`; reject
                    // oversized replies to prevent out-of-bounds slices or memory abuse.
                    if actual > done.req_len as usize {
                        return Err(PipelineReadError::Transport(BackendError::Io(format!(
                            "SFTP server returned oversized data ({actual} > requested {})",
                            done.req_len
                        ))));
                    }

                    if actual == 0 {
                        eof_offset = eof_offset.min(done.offset);
                        continue;
                    }

                    if done.offset < eof_offset {
                        let rel = (done.offset - base_offset) as usize;
                        let copy_len = actual.min(want_len.saturating_sub(rel));
                        out[rel..rel + copy_len].copy_from_slice(&bytes[..copy_len]);
                        let written_end = done.offset.saturating_add(copy_len as u64);
                        if written_end > highest_written_end {
                            highest_written_end = written_end;
                        }
                    }

                    // Once we receive real data, ramp pipeline window immediately to full depth.
                    cur_window = max_depth;

                    if actual < done.req_len as usize {
                        let gap_off = done.offset.saturating_add(actual as u64);
                        let gap_len = done.req_len - actual as u32;
                        if gap_off < eof_offset {
                            gap_queue.push_back((gap_off, gap_len));
                            short_candidates.push((gap_off, actual as u32));
                        }
                    }
                }
                Err(SftpErr::Status(ref st)) if st.status_code == StatusCode::Eof => {
                    eof_offset = eof_offset.min(done.offset);
                }
                Err(SftpErr::Status(st)) => {
                    return Err(PipelineReadError::Reusable(map_sftp_err(SftpErr::Status(
                        st,
                    ))));
                }
                Err(SftpErr::Timeout) => {
                    return Err(PipelineReadError::Transport(BackendError::Timeout));
                }
                Err(other) => {
                    return Err(PipelineReadError::Transport(map_sftp_err(other)));
                }
            }
        }

        // Confirm whether any recorded short read was genuinely caused by a server packet cap
        // (proven when valid bytes were received strictly beyond the short read's gap offset).
        if !short_candidates.is_empty() {
            let mut confirmed_cap: Option<u32> = None;
            short_candidates.retain(|&(gap_off, cap)| {
                if highest_written_end > gap_off {
                    confirmed_cap = Some(confirmed_cap.map_or(cap, |prev| prev.min(cap)));
                    false
                } else {
                    gap_off < eof_offset
                }
            });
            if let Some(cap) = confirmed_cap {
                let safe_cap = cap.max(1);
                if safe_cap < pkt_len {
                    pkt_len = safe_cap;
                    let mut cur = learned_pkt_len.load(Ordering::Relaxed);
                    while cur == 0 || safe_cap < cur {
                        match learned_pkt_len.compare_exchange_weak(
                            cur,
                            safe_cap,
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                        ) {
                            Ok(_) => break,
                            Err(actual) => cur = actual,
                        }
                    }
                }
            }
        }
    }

    let final_len = eof_offset
        .saturating_sub(base_offset)
        .min(want_len as u64) as usize;
    Ok(final_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use russh_sftp::protocol::{Status, Version};

    struct ShortReadServer {
        payload: Vec<u8>,
        cap: usize,
        oversized_evil: bool,
    }

    impl russh_sftp::server::Handler for ShortReadServer {
        type Error = StatusCode;

        fn unimplemented(&self) -> Self::Error {
            StatusCode::OpUnsupported
        }

        async fn init(
            &mut self,
            _version: u32,
            _extensions: HashMap<String, String>,
        ) -> Result<Version, Self::Error> {
            Ok(Version::new())
        }

        async fn read(
            &mut self,
            id: u32,
            _handle: SftpHandle,
            offset: u64,
            len: u32,
        ) -> Result<Data, Self::Error> {
            if self.oversized_evil {
                return Ok(Data {
                    id,
                    data: vec![0xAA; (len as usize) + 4096],
                });
            }
            let off = offset as usize;
            if off >= self.payload.len() {
                return Err(StatusCode::Eof);
            }
            let n = (len as usize)
                .min(self.cap)
                .min(self.payload.len() - off);
            Ok(Data {
                id,
                data: self.payload[off..off + n].to_vec(),
            })
        }

        async fn close(&mut self, id: u32, _handle: SftpHandle) -> Result<Status, Self::Error> {
            Ok(Status {
                id,
                status_code: StatusCode::Ok,
                error_message: String::from("Ok"),
                language_tag: String::from("en-US"),
            })
        }
    }

    #[tokio::test]
    async fn recovers_from_non_power_of_two_short_reads_and_learns_server_cap() {
        let payload: Vec<u8> = (0..(512 * 1024))
            .map(|i| ((i * 31 + 7) % 251) as u8)
            .collect();
        let server_cap = 17_000usize; // deliberately weird non-power-of-two server cap!

        let (client, server) = tokio::io::duplex(256 * 1024);
        let handler = ShortReadServer {
            payload: payload.clone(),
            cap: server_cap,
            oversized_evil: false,
        };
        tokio::spawn(async move {
            russh_sftp::server::run(server, handler).await;
        });

        let raw = Arc::new(RawSftpSession::new(client));
        raw.init().await.unwrap();
        let learned = AtomicU32::new(0);
        let handle = SftpHandle::from(b"h1".to_vec());

        // Read full 512 KiB starting from 64 KiB initial guess -> must recover every gap exactly!
        let mut got = vec![0u8; payload.len()];
        let n = pipelined_read_range(
            &raw,
            &handle,
            0,
            &mut got,
            65_536,
            &learned,
            16,
            Duration::from_secs(5),
            false,
        )
        .await
        .unwrap();
        assert_eq!(&got[..n], &payload[..]);
        assert_eq!(
            learned.load(Ordering::Relaxed),
            server_cap as u32,
            "pipeline should learn the exact server read cap"
        );

        // Also test reading past EOF (requesting 1 MiB when only 100 KiB remains)
        let mut tail = vec![0u8; 1024 * 1024];
        let n_tail = pipelined_read_range(
            &raw,
            &handle,
            (payload.len() - 100_000) as u64,
            &mut tail,
            65_536,
            &learned,
            16,
            Duration::from_secs(5),
            true,
        )
        .await
        .unwrap();
        assert_eq!(&tail[..n_tail], &payload[payload.len() - 100_000..]);
    }

    #[tokio::test]
    async fn rejects_malicious_oversized_data_reply_as_transport_error() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let handler = ShortReadServer {
            payload: Vec::new(),
            cap: 64,
            oversized_evil: true,
        };
        tokio::spawn(async move {
            russh_sftp::server::run(server, handler).await;
        });

        let raw = Arc::new(RawSftpSession::new(client));
        raw.init().await.unwrap();
        let learned = AtomicU32::new(0);
        let handle = SftpHandle::from(b"evil".to_vec());

        let mut dst = [0u8; 64];
        let err = pipelined_read_range(
            &raw,
            &handle,
            0,
            &mut dst,
            64,
            &learned,
            4,
            Duration::from_secs(5),
            false,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, PipelineReadError::Transport(_)));
    }
}
