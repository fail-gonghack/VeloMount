// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Thread-safe multi-profile mount lifecycle manager (`MountManager`).
//!
//! Executes blocking SFTP handshakes and `FileSystemHost::mount` / `unmount` calls on
//! background worker threads and notifies the Win32 tray loop via `WM_APP_MOUNT_UPDATED`.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use velomount_core::{
    format_sha256_colon_hex, has_known_tls_entry, is_app_lock_rel_path, is_velolock_filename,
    record_trusted_tls_fingerprint, remove_known_tls_entry, sanitize_remote_lock_owner,
    winfsp_dl::{current_user_sid_string, FileSystemHost, MountOptions},
    BackendError, ChunkCacheConfig, CloudBackend, CloudConfig, CloudProvider, CrashRecoveryHook,
    DiskBlockCache, DiskCacheCipherMode, DiskCacheConfig, DiskCacheHealthHook, DiskCacheStats,
    DropboxBackend, DropboxConfig, FileLockConfig, FileLockMode, FileLockNoticeHook, FtpBackend, FtpConfig,
    FtpEncoding, FtpSecurityMode, HostKeyPolicy, HttpDirAuth, HttpDirBackend, HttpDirConfig,
    LocalBackend, LockSnapshotEntry, NfsBackend, NfsConfig, OneDriveBackend, OneDriveConfig,
    RefreshTokenRotatedHook, SftpAuth, SftpBackend, SftpConfig, SmbBackend, SmbConfig,
    StagingConfig, StorageBackend, TlsCertPolicy, TlsCertRejection, TlsRejectKind,
    UploadConflictHook, UploadErrorHook, UploadSuccessHook, VeloVfs, VeloVfsConfig,
    VfsTransferSnapshot, VolumeSpaceReport, WriteStrategy,
};

use crate::about_wnd::{
    refresh_about_if_open, velomount_disk_cache_guide_url, velomount_file_lock_guide_url,
};
use crate::activity_log::refresh_activity_log_if_open;
use crate::config::{
    clamp_auto_mount_delay_secs, default_disk_cache_dir, default_known_hosts_path,
    default_known_tls_certs_path, export_profiles_to_json_file, import_profiles_from_json_file,
    profile_staging_dir, sanitize_settings_window_height, AppConfig, DiskCacheAppConfig,
    DriveMountMode, DriveProfile, FtpSecurityKind, HostKeyMode, NotificationMode,
    ProfileBackendKind, SftpAuthKind, TlsTrustKind,
};
use crate::disk_cache_wnd::refresh_disk_cache_wnd_if_open;
use crate::drive_icon::{
    extract_drive_letter, icon_index_for_profile, is_drive_letter_in_use, preferred_explorer_label,
    DriveIconGuard, DriveLabelGuard,
};
use crate::fluent_ui::backend_visual_spec;
use crate::i18n::{normalize_preference, set_language_preference, t, tf};
use crate::win32_ui::{
    current_local_timestamps, to_wide, MessageBoxW, PostMessageW, IDYES, MB_DEFBUTTON2,
    MB_ICONERROR, MB_ICONINFORMATION, MB_ICONQUESTION, MB_ICONWARNING, MB_OK, MB_YESNO,
    WM_APP_MOUNT_UPDATED, WM_APP_NOTIFICATION, WM_APP_TLS_PROMPT,
};

const MAX_ACTIVITY_LOG_ENTRIES: usize = 200;
const UI_SPACE_CACHE_TTL: Duration = Duration::from_secs(30);
const UI_SPACE_POST_WRITE_DEBOUNCE: Duration = Duration::from_secs(5);

/// Severity level for in-memory session activity & diagnostic log entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivityLevel {
    Info,
    Success,
    Warning,
    Error,
}

/// Bounded in-memory event record (never persisted to disk, never stores credentials).
#[derive(Clone, Debug)]
pub struct ActivityLogEntry {
    pub time_hms: String,
    pub time_full: String,
    pub level: ActivityLevel,
    pub source: String,
    pub message: String,
}

/// Formats a byte count into a concise human-readable label (`"420 B"`, `"32.0 KB"`, `"4.2 MB"`, `"1.85 GB"`, `"7.50 TB"`).
pub fn format_human_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    const PB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MB {
        format!("{:.1} KB", b / KB)
    } else if b < GB {
        format!("{:.1} MB", b / MB)
    } else if b < TB {
        format!("{:.2} GB", b / GB)
    } else if b < PB {
        format!("{:.2} TB", b / TB)
    } else {
        format!("{:.2} PB", b / PB)
    }
}

fn used_percent(total_bytes: u64, free_bytes: u64) -> u64 {
    if total_bytes == 0 {
        return 0;
    }
    let used = total_bytes.saturating_sub(free_bytes.min(total_bytes));
    ((used as f64 / total_bytes as f64) * 100.0).round() as u64
}

fn format_volume_paths_label(paths: &[String]) -> String {
    if paths.is_empty() {
        return String::from("/");
    }
    if paths.len() <= 3 {
        paths.join(", ")
    } else {
        let head = paths[..2].join(", ");
        let more = (paths.len() - 2).to_string();
        tf("vol.paths_more", &[("head", head.as_str()), ("more", more.as_str())])
    }
}

/// Formats all shared folders residing on a single physical volume for the full detail modal.
fn format_volume_paths_full(paths: &[String]) -> String {
    if paths.is_empty() {
        String::from("/")
    } else {
        paths.join(", ")
    }
}

/// Formats a `VolumeSpaceReport` as an appendable suffix for the Connection Test result dialog.
pub fn format_volume_space_for_conn_dialog(report: &VolumeSpaceReport) -> String {
    if report.volumes.is_empty() {
        return String::new();
    }
    let total_s = format_human_bytes(report.summary.total_bytes);
    let free_s = format_human_bytes(report.summary.free_bytes);
    let pct_s = used_percent(report.summary.total_bytes, report.summary.free_bytes).to_string();
    if report.volumes.len() == 1 {
        return tf(
            "vol.conn_single_line",
            &[
                ("free", free_s.as_str()),
                ("total", total_s.as_str()),
                ("pct", pct_s.as_str()),
            ],
        );
    }

    let count_s = report.volumes.len().to_string();
    let mut out = tf(
        "vol.conn_multi_header",
        &[
            ("count", count_s.as_str()),
            ("free", free_s.as_str()),
            ("total", total_s.as_str()),
        ],
    );
    for vol in &report.volumes {
        let paths_s = format_volume_paths_label(&vol.paths);
        let vf = format_human_bytes(vol.free_bytes);
        let vt = format_human_bytes(vol.total_bytes);
        let vp = used_percent(vol.total_bytes, vol.free_bytes).to_string();
        out.push_str("\n   ");
        out.push_str(&tf(
            "vol.entry_line",
            &[
                ("paths", paths_s.as_str()),
                ("free", vf.as_str()),
                ("total", vt.as_str()),
                ("pct", vp.as_str()),
            ],
        ));
    }
    out
}

/// Formats a `VolumeSpaceReport` for the on-demand "Volume Capacity" modal dialog.
pub fn format_volume_space_modal_body(report: &VolumeSpaceReport) -> String {
    if report.volumes.is_empty() {
        return String::from(t("vol.virtual_quota"));
    }
    let total_s = format_human_bytes(report.summary.total_bytes);
    let free_s = format_human_bytes(report.summary.free_bytes);
    let pct_s = used_percent(report.summary.total_bytes, report.summary.free_bytes).to_string();
    if report.volumes.len() == 1 {
        let summary = tf(
            "vol.single_summary",
            &[
                ("free", free_s.as_str()),
                ("total", total_s.as_str()),
                ("pct", pct_s.as_str()),
            ],
        );
        let vol = &report.volumes[0];
        let has_named_shares =
            vol.paths.len() > 1 || (vol.paths.len() == 1 && vol.paths[0] != "/");
        if has_named_shares {
            let paths_s = format_volume_paths_full(&vol.paths);
            let entry = tf(
                "vol.entry_line",
                &[
                    ("paths", paths_s.as_str()),
                    ("free", free_s.as_str()),
                    ("total", total_s.as_str()),
                    ("pct", pct_s.as_str()),
                ],
            );
            return format!("{summary}\n\n{entry}");
        }
        return summary;
    }

    let count_s = report.volumes.len().to_string();
    let mut lines = Vec::with_capacity(report.volumes.len() + 3);
    lines.push(tf(
        "vol.multi_header",
        &[
            ("count", count_s.as_str()),
            ("free", free_s.as_str()),
            ("total", total_s.as_str()),
            ("pct", pct_s.as_str()),
        ],
    ));
    lines.push(String::new());
    for vol in &report.volumes {
        let paths_s = format_volume_paths_full(&vol.paths);
        let vf = format_human_bytes(vol.free_bytes);
        let vt = format_human_bytes(vol.total_bytes);
        let vp = used_percent(vol.total_bytes, vol.free_bytes).to_string();
        lines.push(tf(
            "vol.entry_line",
            &[
                ("paths", paths_s.as_str()),
                ("free", vf.as_str()),
                ("total", vt.as_str()),
                ("pct", vp.as_str()),
            ],
        ));
    }
    lines.push(String::new());
    lines.push(String::from(t("vol.multi_hint")));
    lines.join("\n")
}

/// Formats a compact multi-line Fluent hover tooltip for the inline Dashboard volume bar widget,
/// highlighting `hovered_bar` (when hovering a specific column bar) with `▸`.
pub fn format_volume_space_tooltip(
    report: &VolumeSpaceReport,
    hovered_bar: Option<usize>,
) -> String {
    if report.volumes.is_empty() {
        return String::new();
    }
    let total_s = format_human_bytes(report.summary.total_bytes);
    let free_s = format_human_bytes(report.summary.free_bytes);
    let pct_s = used_percent(report.summary.total_bytes, report.summary.free_bytes).to_string();
    if report.volumes.len() == 1 {
        let vol = &report.volumes[0];
        let has_named_shares =
            vol.paths.len() > 1 || (vol.paths.len() == 1 && vol.paths[0] != "/");
        if has_named_shares {
            let paths_s = format_volume_paths_label(&vol.paths);
            return format!(
                "{}\n{}",
                tf(
                    "vol.tip_entry_active",
                    &[
                        ("paths", paths_s.as_str()),
                        ("free", free_s.as_str()),
                        ("total", total_s.as_str()),
                        ("pct", pct_s.as_str()),
                    ],
                ),
                t("vol.tip_click_hint")
            );
        }
        return format!(
            "{}\n{}",
            tf(
                "vol.single_summary",
                &[
                    ("free", free_s.as_str()),
                    ("total", total_s.as_str()),
                    ("pct", pct_s.as_str()),
                ],
            ),
            t("vol.tip_click_hint")
        );
    }

    let count_s = report.volumes.len().to_string();
    let mut lines = Vec::with_capacity(report.volumes.len().min(10) + 3);
    lines.push(tf(
        "vol.multi_header",
        &[
            ("count", count_s.as_str()),
            ("free", free_s.as_str()),
            ("total", total_s.as_str()),
            ("pct", pct_s.as_str()),
        ],
    ));
    for (idx, vol) in report.volumes.iter().enumerate() {
        let paths_s = format_volume_paths_label(&vol.paths);
        let vf = format_human_bytes(vol.free_bytes);
        let vt = format_human_bytes(vol.total_bytes);
        let vp = used_percent(vol.total_bytes, vol.free_bytes).to_string();
        let key = if hovered_bar == Some(idx) {
            "vol.tip_entry_active"
        } else {
            "vol.tip_entry"
        };
        lines.push(tf(
            key,
            &[
                ("paths", paths_s.as_str()),
                ("free", vf.as_str()),
                ("total", vt.as_str()),
                ("pct", vp.as_str()),
            ],
        ));
    }
    lines.push(String::from(t("vol.tip_click_hint")));
    lines.join("\n")
}

/// Formats a byte-per-second throughput rate (`"64 KB/s"`, `"18.4 MB/s"`, `"1.12 GB/s"`).
pub fn format_human_rate(bytes_per_sec: f64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let bps = bytes_per_sec.max(0.0);
    if bps < MB {
        format!("{:.0} KB/s", (bps / KB).max(1.0))
    } else if bps < GB {
        format!("{:.1} MB/s", bps / MB)
    } else {
        format!("{:.2} GB/s", bps / GB)
    }
}

/// Severity level for tray balloon notifications (`NIF_INFO`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeLevel {
    Info,
    Warning,
    Error,
}

/// Queued user-facing tray balloon notification.
#[derive(Clone, Debug)]
pub struct TrayNotice {
    pub title: String,
    pub body: String,
    pub level: NoticeLevel,
    pub action_url: Option<String>,
}

/// Exponential backoff schedule (in seconds) for transient boot auto-mount failures
/// (e.g. MEGAcmd, VPN, or Wi-Fi still starting up after Windows logon).
pub const BOOT_RETRY_BACKOFF_SECS: &[u16] = &[3, 6, 12];

/// Live runtime status of a `DriveProfile`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MountState {
    Stopped,
    /// Waiting before background auto-mount (`retry_attempt == 0`) or waiting between
    /// transient boot auto-mount retries (`retry_attempt >= 1`).
    Waiting {
        remaining_secs: u16,
        retry_attempt: u8,
    },
    Connecting,
    Mounted { drive: String },
    Unmounting,
    Error(String),
}

impl MountState {
    pub fn display_label(&self) -> String {
        match self {
            Self::Stopped => String::from(t("state.stopped")),
            Self::Waiting {
                remaining_secs,
                retry_attempt: 0,
            } => tf(
                "state.waiting_delay",
                &[("secs", &remaining_secs.to_string())],
            ),
            Self::Waiting {
                remaining_secs,
                retry_attempt,
            } => tf(
                "state.waiting_retry",
                &[
                    ("attempt", &retry_attempt.to_string()),
                    ("max", &BOOT_RETRY_BACKOFF_SECS.len().to_string()),
                    ("secs", &remaining_secs.to_string()),
                ],
            ),
            Self::Connecting => String::from(t("state.connecting")),
            Self::Mounted { drive } => tf("state.mounted", &[("drive", drive)]),
            Self::Unmounting => String::from(t("state.unmounting")),
            Self::Error(msg) => tf("state.error", &[("msg", msg)]),
        }
    }

    pub fn mounted_drive(&self) -> Option<&str> {
        match self {
            Self::Mounted { drive } => Some(drive.as_str()),
            _ => None,
        }
    }
}

/// Outcome of an asynchronous pre-mount connection test probe.
#[derive(Clone, Debug)]
pub struct ConnectionTestReport {
    /// Single-line status summary displayed in the Settings window banner.
    pub status_bar_summary: String,
    /// Multi-line localized diagnostic summary displayed in the result dialog.
    pub dialog_body: String,
}

/// Detailed connection failure carrying an optional structured TLS rejection so interactive
/// UI flows can prompt the user before trusting a self-signed or rotated server certificate.
#[derive(Clone, Debug)]
pub struct ConnectFailure {
    pub message: String,
    pub tls_rejection: Option<TlsCertRejection>,
    /// `true` strictly for transient transport/readiness failures (`BackendError::Io` or
    /// `BackendError::Timeout`) that are safe to retry during non-interactive boot auto-mount.
    /// Auth failures (`PermissionDenied`), TLS trust rejections, invalid paths, and missing
    /// config values are NEVER retried (preventing `fail2ban` lockouts and useless loops).
    pub retryable_on_boot: bool,
}

impl ConnectFailure {
    fn plain(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            tls_rejection: None,
            retryable_on_boot: false,
        }
    }

    fn from_backend(proto_key: &'static str, proto_name: &str, err: BackendError) -> Self {
        let retryable_on_boot = matches!(err, BackendError::Io(_) | BackendError::Timeout);
        if let BackendError::TlsUntrusted(rej) = err {
            Self {
                message: format_tls_rejection_error(&rej),
                tls_rejection: Some(rej),
                retryable_on_boot: false,
            }
        } else {
            let err_s = err.to_string();
            let msg = if proto_key == "err.http_connect_failed"
                || proto_key == "err.nfs_connect_failed"
            {
                tf(proto_key, &[("error", err_s.as_str())])
            } else {
                tf(proto_key, &[("proto", proto_name), ("error", err_s.as_str())])
            };
            Self {
                message: msg,
                tls_rejection: None,
                retryable_on_boot,
            }
        }
    }
}

/// Pending interactive TLS certificate trust prompt queued for the main Win32 UI thread.
#[derive(Clone, Debug)]
pub struct PendingTlsPrompt {
    pub profile_id: String,
    pub profile_name: String,
    pub rejection: TlsCertRejection,
}

/// Returns `true` ONLY when `rej` is eligible for an interactive YES/NO fingerprint confirmation
/// prompt (`UntrustedNew` or `FingerprintChanged`). Strictly returns `false` for `WebPkiDowngrade`
/// (hard-blocked MITM downgrade), `SystemRootsRejected`, and explicit `PinMismatch`.
pub fn is_promptable_tls_rejection(rej: &TlsCertRejection) -> bool {
    matches!(
        rej.kind,
        TlsRejectKind::UntrustedNew | TlsRejectKind::FingerprintChanged { .. }
    )
}

/// Formats a localized user-facing diagnostic error message for any `TlsCertRejection`.
pub fn format_tls_rejection_error(rej: &TlsCertRejection) -> String {
    let port_s = rej.port.to_string();
    match &rej.kind {
        TlsRejectKind::WebPkiDowngrade => tf(
            "tls.err.webpki_downgrade",
            &[
                ("host", rej.host.as_str()),
                ("port", port_s.as_str()),
                ("sha256", rej.actual_sha256.as_str()),
            ],
        ),
        TlsRejectKind::WebPkiCertExpired => tf(
            "tls.err.webpki_expired",
            &[
                ("host", rej.host.as_str()),
                ("port", port_s.as_str()),
                ("sha256", rej.actual_sha256.as_str()),
            ],
        ),
        TlsRejectKind::UntrustedNew => tf(
            "tls.err.untrusted_needs_confirm",
            &[
                ("host", rej.host.as_str()),
                ("port", port_s.as_str()),
                ("sha256", rej.actual_sha256.as_str()),
            ],
        ),
        TlsRejectKind::FingerprintChanged { .. } => tf(
            "tls.err.changed_needs_confirm",
            &[
                ("host", rej.host.as_str()),
                ("port", port_s.as_str()),
                ("sha256", rej.actual_sha256.as_str()),
            ],
        ),
        TlsRejectKind::SystemRootsRejected => tf(
            "tls.err.system_roots",
            &[
                ("host", rej.host.as_str()),
                ("port", port_s.as_str()),
                ("sha256", rej.actual_sha256.as_str()),
            ],
        ),
        TlsRejectKind::PinMismatch { expected_sha256 } => tf(
            "tls.err.pin_mismatch",
            &[
                ("host", rej.host.as_str()),
                ("port", port_s.as_str()),
                ("expected", expected_sha256.as_str()),
                ("actual", rej.actual_sha256.as_str()),
            ],
        ),
    }
}

fn format_two_line_hex(sha256_fp: &str) -> String {
    let Some(hex) = format_sha256_colon_hex(sha256_fp) else {
        return sha256_fp.to_string();
    };
    let parts: Vec<&str> = hex.split(':').collect();
    if parts.len() == 32 {
        format!("{}\n{}", parts[..16].join(":"), parts[16..].join(":"))
    } else {
        hex
    }
}

/// Shows an informational red-error (`MB_OK | MB_ICONERROR`, NO Yes/No bypass) alert when a
/// previously WebPKI-verified server downgrades to an untrusted self-signed certificate.
pub fn show_tls_downgrade_blocked_alert(owner_hwnd: isize, rej: &TlsCertRejection) {
    if rej.kind != TlsRejectKind::WebPkiDowngrade {
        return;
    }
    let port_s = rej.port.to_string();
    let hex_s = format_two_line_hex(&rej.actual_sha256);
    let title_w = to_wide(t("tls.err.webpki_downgrade_title"));
    let body_w = to_wide(&tf(
        "tls.err.webpki_downgrade_dialog",
        &[
            ("host", rej.host.as_str()),
            ("port", port_s.as_str()),
            ("sha256", rej.actual_sha256.as_str()),
            ("hex", hex_s.as_str()),
        ],
    ));
    unsafe {
        MessageBoxW(owner_hwnd, body_w.as_ptr(), title_w.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

/// Shows a clear warning (`MB_OK | MB_ICONWARNING`) when a previously WebPKI-verified host
/// presents the **exact same leaf certificate** after expiration (e.g. failed Let's Encrypt
/// renewal on a NAS), avoiding a false MITM alarm while still blocking insecure fallback.
pub fn show_tls_expired_alert(owner_hwnd: isize, rej: &TlsCertRejection) {
    if rej.kind != TlsRejectKind::WebPkiCertExpired {
        return;
    }
    let port_s = rej.port.to_string();
    let hex_s = format_two_line_hex(&rej.actual_sha256);
    let title_w = to_wide(t("tls.err.webpki_expired_title"));
    let body_w = to_wide(&tf(
        "tls.err.webpki_expired_dialog",
        &[
            ("host", rej.host.as_str()),
            ("port", port_s.as_str()),
            ("sha256", rej.actual_sha256.as_str()),
            ("hex", hex_s.as_str()),
        ],
    ));
    unsafe {
        MessageBoxW(
            owner_hwnd,
            body_w.as_ptr(),
            title_w.as_ptr(),
            MB_OK | MB_ICONWARNING,
        );
    }
}

/// Extracts the TLS target `(host, port)` for profiles that use `known_tls_certs`
/// (`WebDav` over `https://`, custom `S3` over `https://`, `HttpDir` over `https://`,
/// and `Ftp` with Explicit/Implicit TLS). Returns `None` for plain HTTP/FTP or non-TLS backends.
pub fn extract_tls_host_port(prof: &DriveProfile) -> Option<(String, u16)> {
    fn parse_https_url(raw: &str) -> Option<(String, u16)> {
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("HTTPS://"))?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("").trim();
        let host_port = authority
            .rsplit_once('@')
            .map(|(_, hp)| hp)
            .unwrap_or(authority);
        if host_port.is_empty() {
            return None;
        }
        if let Some(after_bracket) = host_port.strip_prefix('[') {
            let (ipv6, tail) = after_bracket.split_once(']')?;
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p > 0)
                .unwrap_or(443);
            return (!ipv6.is_empty()).then(|| (ipv6.to_ascii_lowercase(), port));
        }
        let (host, port) = match host_port.rsplit_once(':') {
            Some((h, p_str)) => match p_str.parse::<u16>() {
                Ok(p) if p > 0 => (h, p),
                _ => (host_port, 443),
            },
            None => (host_port, 443),
        };
        let host = host.trim();
        (!host.is_empty()).then(|| (host.to_ascii_lowercase(), port))
    }

    match prof.backend_kind {
        ProfileBackendKind::WebDav => parse_https_url(&prof.webdav_endpoint),
        ProfileBackendKind::S3 => parse_https_url(&prof.s3_endpoint),
        ProfileBackendKind::HttpDir => parse_https_url(&prof.http_endpoint),
        ProfileBackendKind::Ftp if prof.ftp_security != FtpSecurityKind::Plain => {
            let host = prof.ftp_host.trim();
            if host.is_empty() {
                return None;
            }
            let port = if prof.ftp_port > 0 {
                prof.ftp_port
            } else if prof.ftp_security == FtpSecurityKind::ImplicitTls {
                990
            } else {
                21
            };
            Some((host.to_ascii_lowercase(), port))
        }
        _ => None,
    }
}

/// Returns `true` if `known_tls_certs` currently stores a trust entry for `(host, port)`.
pub fn has_saved_tls_trust(host: &str, port: u16) -> bool {
    has_known_tls_entry(&default_known_tls_certs_path(), host, port)
}

/// Removes any saved TLS trust record (`WEBPKI` marker or pinned SHA-256) for `(host, port)`.
pub fn reset_saved_tls_trust(host: &str, port: u16) -> Result<bool, String> {
    remove_known_tls_entry(&default_known_tls_certs_path(), host, port)
}

/// Shows a Win32 YES/NO confirmation dialog on the UI thread displaying the server's SHA-256
/// certificate fingerprint. If approved, persists the pin in `known_tls_certs` and returns
/// `Ok(true)` so the caller can immediately retry connecting.
pub fn prompt_tls_certificate_trust(
    owner_hwnd: isize,
    rej: &TlsCertRejection,
) -> Result<bool, String> {
    if !is_promptable_tls_rejection(rej) {
        return Ok(false);
    }
    let port_s = rej.port.to_string();
    let hex_s = format_two_line_hex(&rej.actual_sha256);

    let (title, body, icon_flag) = match &rej.kind {
        TlsRejectKind::UntrustedNew if rej.is_private_network => (
            t("tls.prompt.lan_title"),
            tf(
                "tls.prompt.lan_body",
                &[
                    ("host", rej.host.as_str()),
                    ("port", port_s.as_str()),
                    ("sha256", rej.actual_sha256.as_str()),
                    ("hex", hex_s.as_str()),
                ],
            ),
            MB_ICONQUESTION,
        ),
        TlsRejectKind::UntrustedNew => (
            t("tls.prompt.public_title"),
            tf(
                "tls.prompt.public_body",
                &[
                    ("host", rej.host.as_str()),
                    ("port", port_s.as_str()),
                    ("sha256", rej.actual_sha256.as_str()),
                    ("hex", hex_s.as_str()),
                ],
            ),
            MB_ICONWARNING,
        ),
        TlsRejectKind::FingerprintChanged { expected_sha256 } => (
            t("tls.prompt.changed_title"),
            tf(
                "tls.prompt.changed_body",
                &[
                    ("host", rej.host.as_str()),
                    ("port", port_s.as_str()),
                    ("old_sha256", expected_sha256.as_str()),
                    ("new_sha256", rej.actual_sha256.as_str()),
                    ("hex", hex_s.as_str()),
                ],
            ),
            MB_ICONWARNING,
        ),
        _ => return Ok(false),
    };

    let title_w = to_wide(title);
    let body_w = to_wide(&body);
    let ans = unsafe {
        MessageBoxW(
            owner_hwnd,
            body_w.as_ptr(),
            title_w.as_ptr(),
            MB_YESNO | icon_flag | MB_DEFBUTTON2,
        )
    };
    if ans == IDYES {
        record_trusted_tls_fingerprint(
            &default_known_tls_certs_path(),
            &rej.host,
            rej.port,
            &rej.actual_sha256,
        )?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Computes a deterministic NetBIOS-safe (`<= 15` chars) per-Windows-user UNC server name
/// (`"velo-<6hex>"`) from `sid_or_user` so different Windows accounts on the same machine
/// never collide in WinFsp's machine-global MUP namespace (`STATUS_OBJECT_NAME_COLLISION`).
pub(crate) fn user_unc_server_for_identity(sid_or_user: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in sid_or_user.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let tag = (hash ^ (hash >> 24)) & 0x00FF_FFFF;
    format!("velo-{tag:06x}")
}

fn current_user_unc_server() -> &'static str {
    static UNC_SERVER: OnceLock<String> = OnceLock::new();
    UNC_SERVER
        .get_or_init(|| {
            let ident = current_user_sid_string()
                .or_else(|| std::env::var("USERNAME").ok().filter(|s| !s.trim().is_empty()))
                .unwrap_or_else(|| String::from("default"));
            user_unc_server_for_identity(&ident)
        })
        .as_str()
}

/// Computes the WinFsp dispatcher thread budget so metadata lookups (`stat`/`list_dir`)
/// always retain free dispatcher threads even when all `effective_concurrent_reads` permits
/// are occupied by slow remote reads.
pub(crate) fn dispatcher_threads_for_mount(
    effective_concurrent_reads: usize,
    is_low_spec: bool,
) -> u32 {
    if is_low_spec {
        effective_concurrent_reads.saturating_add(4).clamp(6, 12) as u32
    } else {
        effective_concurrent_reads.saturating_add(6).clamp(12, 24) as u32
    }
}

/// Computes a deterministic non-zero 32-bit volume serial number from `profile_id`
/// so multiple concurrent `WinFsp.Disk` local-disk mounts never share the same volume serial
/// in Windows Explorer, Search, or backup tools.
pub(crate) fn volume_serial_for_profile(profile_id: &str) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in profile_id.as_bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    if hash == 0 {
        0x5645_4C4F // "VELO"
    } else {
        hash
    }
}

fn make_mount_options(
    prof: &DriveProfile,
    share_tag: &str,
    fs_name: &str,
    read_only: bool,
    dispatcher_threads: u32,
) -> MountOptions {
    let base = match prof.mount_mode {
        DriveMountMode::Network => MountOptions::network(current_user_unc_server(), share_tag),
        DriveMountMode::LocalDisk => MountOptions::disk(),
    };
    base.with_file_system_name(fs_name)
        .with_read_only(read_only)
        .with_dispatcher_threads(dispatcher_threads)
        .with_volume_serial_number(volume_serial_for_profile(&prof.id))
}

/// Polymorphic live mount guard erasing the concrete `StorageBackend` type.
trait ActiveMountHandle: Send + Sync {
    fn refresh_caches(&self);
    fn active_locks(&self) -> Vec<LockSnapshotEntry>;
    fn pending_uploads(&self) -> usize;
    fn transfer_snapshot(&self) -> VfsTransferSnapshot;
    fn volume_space_report(&self, force_refresh: bool) -> Result<VolumeSpaceReport, String>;
    /// Non-blocking pure-RAM lookup of the most recently cached volume capacity report.
    /// Returns `Some((report, age))` if already populated, or `None` if not yet fetched.
    fn cached_volume_space_report(&self) -> Option<(VolumeSpaceReport, Duration)>;
    /// Spawns a deduplicated single-shot background thread to refresh the cached volume report
    /// and posts `WM_APP_MOUNT_UPDATED` to `notify_hwnd` upon completion (never blocks UI thread).
    /// When `force_backend` is `true`, invalidates the backend's internal TTL space cache first.
    fn trigger_volume_space_refresh_async(&self, notify_hwnd: isize, force_backend: bool);
    fn force_unlock_all(&self) -> usize;
    fn flush_and_unmount(&self);
}

struct HostedVfs<B: StorageBackend> {
    host: RwLock<Option<FileSystemHost<VeloVfs<B>>>>,
    space_cache: Arc<Mutex<Option<(Instant, VolumeSpaceReport)>>>,
    space_refreshing: Arc<AtomicBool>,
    /// Kept AFTER `host` so Rust's declaration-order drop always unmounts WinFsp first
    /// and cleans up the per-drive Explorer icon registration immediately afterward.
    drive_icon: Mutex<Option<DriveIconGuard>>,
    /// Kept alive for the lifetime of the mount so `Drop` cleans up `MountPoints2\_LabelFromReg`.
    drive_label: Mutex<Option<DriveLabelGuard>>,
}

impl<B: StorageBackend> ActiveMountHandle for HostedVfs<B> {
    fn refresh_caches(&self) {
        if let Some(host) = self.host.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
            host.fs().clear_caches();
        }
        *self.space_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn active_locks(&self) -> Vec<LockSnapshotEntry> {
        self.host
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|h| h.fs().active_locks_snapshot())
            .unwrap_or_default()
    }

    fn pending_uploads(&self) -> usize {
        self.host
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map_or(0, |h| h.fs().pending_upload_count())
    }

    fn transfer_snapshot(&self) -> VfsTransferSnapshot {
        self.host
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|h| h.fs().transfer_snapshot())
            .unwrap_or_default()
    }

    fn volume_space_report(&self, force_refresh: bool) -> Result<VolumeSpaceReport, String> {
        if !force_refresh {
            let guard = self.space_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((ts, rep)) = guard.as_ref() {
                if ts.elapsed() < UI_SPACE_CACHE_TTL {
                    return Ok(rep.clone());
                }
            }
        }
        let report = {
            let guard = self.host.read().unwrap_or_else(|e| e.into_inner());
            let Some(host) = guard.as_ref() else {
                return Err(String::from("drive is not mounted"));
            };
            host.fs()
                .volume_space_report(force_refresh)
                .map_err(|e| e.to_string())?
        };
        *self.space_cache.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((Instant::now(), report.clone()));
        Ok(report)
    }

    fn cached_volume_space_report(&self) -> Option<(VolumeSpaceReport, Duration)> {
        let guard = self.space_cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.as_ref().map(|(ts, rep)| (rep.clone(), ts.elapsed()))
    }

    fn trigger_volume_space_refresh_async(&self, notify_hwnd: isize, force_backend: bool) {
        let Some(backend) = self
            .host
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|h| h.fs().backend().clone())
        else {
            return;
        };
        if self.space_refreshing.swap(true, Ordering::AcqRel) {
            return;
        }
        let cache = self.space_cache.clone();
        let refreshing = self.space_refreshing.clone();
        let spawned = std::thread::Builder::new()
            .name(String::from("velomount-space-probe"))
            .spawn(move || {
                if force_backend {
                    backend.invalidate_space_cache();
                }
                if let Ok(report) = backend.volume_space_report() {
                    *cache.lock().unwrap_or_else(|e| e.into_inner()) =
                        Some((Instant::now(), report));
                    if notify_hwnd != 0 {
                        unsafe {
                            let _ = PostMessageW(notify_hwnd, WM_APP_MOUNT_UPDATED, 0, 0);
                        }
                    }
                }
                refreshing.store(false, Ordering::Release);
            });
        if spawned.is_err() {
            self.space_refreshing.store(false, Ordering::Release);
        }
    }

    fn force_unlock_all(&self) -> usize {
        let guard = self.host.read().unwrap_or_else(|e| e.into_inner());
        let Some(host) = guard.as_ref() else {
            return 0;
        };
        let locks = host.fs().active_locks_snapshot();
        let mut unlocked = 0usize;
        for entry in locks {
            if host.fs().force_unlock(&entry.path).is_ok() {
                unlocked += 1;
            }
        }
        unlocked
    }

    fn flush_and_unmount(&self) {
        let taken = self.host.write().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(mut host) = taken {
            let _ = host
                .fs()
                .flush_pending_uploads(Duration::from_secs(15));
            host.fs().file_lock().release_all_owned();
            host.unmount();
            drop(host);
        }
        let _ = self
            .drive_icon
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let _ = self
            .drive_label
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
    }
}

/// Mounts `vfs` via WinFsp and binds clean RAII File Explorer icon & label guards for single-letter drives.
fn mount_vfs_host<B: StorageBackend + 'static>(
    vfs: VeloVfs<B>,
    options: MountOptions,
    mp_arg: Option<&str>,
    drive_icon_index: Option<i32>,
    explorer_label: Option<(&str, &str)>,
) -> Result<(String, Arc<dyn ActiveMountHandle>), String> {
    let mut host = FileSystemHost::new(vfs, options).map_err(|e| {
        let err = e.to_string();
        tf("err.winfsp_host_failed", &[("error", err.as_str())])
    })?;

    // If an explicit drive letter is requested and currently free, pre-register VeloMount's slim
    // protocol drive icon right before `host.mount` so Explorer paints it on the first arrival.
    // If `host.mount` fails, `pre_icon_guard` drops uncommitted and cleanly restores prior state.
    let mut pre_icon_guard = drive_icon_index.and_then(|icon_idx| {
        mp_arg
            .and_then(extract_drive_letter)
            .filter(|&letter| !is_drive_letter_in_use(letter))
            .and_then(|letter| DriveIconGuard::register(letter, icon_idx))
    });

    // Pre-register clean `MountPoints2\_LabelFromReg` so Explorer displays `Microsoft OneDrive (Y:)`
    // on a single line instead of wrapping `Microsoft_OneDrive(\\velo-xxxxxx) (Y:)` and clipping quota text.
    let mut drive_label = explorer_label.and_then(|(share_tag, label)| {
        DriveLabelGuard::register(current_user_unc_server(), share_tag, label)
    });

    let actual_mp = host.mount(mp_arg).map_err(|e| {
        let err = e.to_string();
        tf("err.mount_failed", &[("error", err.as_str())])
    })?;

    let mounted_letter = extract_drive_letter(&actual_mp);
    if let Some(ref mut lg) = drive_label {
        lg.commit_and_notify(mounted_letter);
    }

    let drive_icon = if let Some(icon_idx) = drive_icon_index {
        let mut guard = match pre_icon_guard.take() {
            Some(g) => Some(g),
            None => mounted_letter.and_then(|letter| DriveIconGuard::register(letter, icon_idx)),
        };
        if let Some(ref mut g) = guard {
            g.commit_and_notify();
        }
        guard
    } else {
        None
    };

    Ok((
        actual_mp,
        Arc::new(HostedVfs {
            host: RwLock::new(Some(host)),
            space_cache: Arc::new(Mutex::new(None)),
            space_refreshing: Arc::new(AtomicBool::new(false)),
            drive_icon: Mutex::new(drive_icon),
            drive_label: Mutex::new(drive_label),
        }),
    ))
}

#[cfg(test)]
type TestMountHook = Arc<
    dyn Fn(&DriveProfile) -> Result<(String, Arc<dyn ActiveMountHandle>), ConnectFailure>
        + Send
        + Sync,
>;

struct ManagerInner {
    config: AppConfig,
    /// Target `profiles.json` path (`None` disables disk persistence in unit tests / `--self-test`).
    config_path: Option<PathBuf>,
    states: HashMap<String, MountState>,
    active_hosts: HashMap<String, Arc<dyn ActiveMountHandle>>,
    /// Tracks WinFsp UNC `share_tag` reservations (`profile_id -> share_tag`) across connecting
    /// and active mounts so simultaneous mounts to the same host IP never collide with
    /// `STATUS_OBJECT_NAME_COLLISION`.
    active_share_tags: HashMap<String, String>,
    /// Per-profile monotonic generation for background auto-mount wait/retry workers.
    /// Bumping a profile's generation (or setting `shutting_down`) wakes `wait_cv` in < 1 ms
    /// so sleeping wait threads cancel immediately without error notices.
    wait_generations: HashMap<String, u64>,
    shutting_down: bool,
    /// Lazily opened shared global L2 SSD block cache pool (`S3-FIFO` dual-zone slabs).
    disk_cache: Option<Arc<DiskBlockCache>>,
    pending_notices: VecDeque<TrayNotice>,
    pending_tls_prompts: VecDeque<PendingTlsPrompt>,
    activity_log: VecDeque<ActivityLogEntry>,
    activity_seq: u64,
    last_notice_url: Option<String>,
    notify_hwnd: isize,
    #[cfg(test)]
    wait_tick_duration: Duration,
    #[cfg(test)]
    test_mount_hook: Option<TestMountHook>,
}

impl ManagerInner {
    fn save_config(&self) -> Result<(), String> {
        match &self.config_path {
            Some(path) => self.config.save_to(path),
            None => Ok(()),
        }
    }

    fn reserve_unique_share_tag(&mut self, profile_id: &str, prof: &DriveProfile) -> String {
        let base = preferred_share_tag_for_profile(prof);
        let tag = allocate_unique_share_tag(&base, &self.active_share_tags, profile_id);
        self.active_share_tags
            .insert(profile_id.to_string(), tag.clone());
        tag
    }

    fn bump_wait_generation(&mut self, profile_id: &str) -> u64 {
        let entry = self
            .wait_generations
            .entry(profile_id.to_string())
            .or_insert(0);
        *entry = entry.wrapping_add(1);
        *entry
    }
}

/// Shared application controller coordinating saved profiles and live WinFsp mounts.
pub struct MountManager {
    inner: Mutex<ManagerInner>,
    wait_cv: Condvar,
}

impl MountManager {
    pub fn new(config: AppConfig) -> Arc<Self> {
        #[cfg(not(test))]
        let config_path = Some(crate::config::default_config_path());
        #[cfg(test)]
        let config_path = None;
        Self::new_with_config_path(config, config_path)
    }

    /// Creates an in-memory manager that never writes to `%APPDATA%\VeloMount\profiles.json`
    /// (used by `--self-test` and isolated tests).
    pub fn new_in_memory(config: AppConfig) -> Arc<Self> {
        Self::new_with_config_path(config, None)
    }

    pub fn new_with_config_path(config: AppConfig, config_path: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(ManagerInner {
                config,
                config_path,
                states: HashMap::new(),
                active_hosts: HashMap::new(),
                active_share_tags: HashMap::new(),
                wait_generations: HashMap::new(),
                shutting_down: false,
                disk_cache: None,
                pending_notices: VecDeque::new(),
                pending_tls_prompts: VecDeque::new(),
                activity_log: VecDeque::with_capacity(64),
                activity_seq: 0,
                last_notice_url: None,
                notify_hwnd: 0,
                #[cfg(test)]
                wait_tick_duration: Duration::from_secs(1),
                #[cfg(test)]
                test_mount_hook: None,
            }),
            wait_cv: Condvar::new(),
        })
    }

    /// Appends an entry to the bounded in-memory session activity ring buffer (`<= 200` entries).
    pub fn record_activity(
        &self,
        level: ActivityLevel,
        source: impl Into<String>,
        message: impl Into<String>,
    ) {
        let (time_hms, time_full) = current_local_timestamps();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.activity_seq += 1;
        if guard.activity_log.len() >= MAX_ACTIVITY_LOG_ENTRIES {
            guard.activity_log.pop_front();
        }
        guard.activity_log.push_back(ActivityLogEntry {
            time_hms,
            time_full,
            level,
            source: source.into(),
            message: message.into(),
        });
    }

    /// Returns recent activity entries in reverse chronological order (newest first).
    pub fn activity_log_snapshot(&self) -> Vec<ActivityLogEntry> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.activity_log.iter().rev().cloned().collect()
    }

    pub fn activity_log_latest_seq(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .activity_seq
    }

    pub fn clear_activity_log(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.activity_log.clear();
        guard.activity_seq += 1;
    }

    pub fn set_notify_hwnd(&self, hwnd: isize) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .notify_hwnd = hwnd;
    }

    pub fn notification_mode(&self) -> NotificationMode {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .effective_notification_mode()
    }

    pub fn set_notification_mode(&self, mode: NotificationMode) -> Result<(), String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.config.set_notification_mode(mode);
        guard.save_config()
    }

    pub fn settings_window_height_logical(&self) -> Option<i32> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .settings_window_height_logical
    }

    /// Persists the main Dashboard/Settings window client height (in 96-DPI logical pixels)
    /// only when the sanitized value changed. Returns `Ok(true)` if saved, `Ok(false)` if unchanged.
    pub fn set_settings_window_height_logical(&self, height_logical: i32) -> Result<bool, String> {
        let normalized = sanitize_settings_window_height(Some(height_logical));
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.config.settings_window_height_logical == normalized {
            return Ok(false);
        }
        guard.config.settings_window_height_logical = normalized;
        guard.save_config()?;
        Ok(true)
    }

    pub fn set_language_preference(&self, pref: &str) -> Result<(), String> {
        let norm = normalize_preference(pref);
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.config.language = norm.clone();
            guard.save_config()?;
        }
        set_language_preference(&norm);
        refresh_about_if_open();
        refresh_activity_log_if_open();
        refresh_disk_cache_wnd_if_open();
        self.post_ui_update();
        Ok(())
    }

    /// Returns a snapshot of the global L2 SSD cache configuration.
    pub fn disk_cache_config(&self) -> DiskCacheAppConfig {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .disk_cache
            .clone()
    }

    fn make_disk_cache_health_hook(self: &Arc<Self>) -> DiskCacheHealthHook {
        let weak_mgr = Arc::downgrade(self);
        Arc::new(move |healthy, detail| {
            if let Some(mgr) = weak_mgr.upgrade() {
                if healthy {
                    mgr.record_activity(
                        ActivityLevel::Success,
                        t("dcache.source_tag"),
                        t("alog.ev.disk_cache_recovered"),
                    );
                    mgr.push_notice(
                        t("notice.disk_cache_recovered_title"),
                        t("notice.disk_cache_recovered_body"),
                        NoticeLevel::Info,
                    );
                } else {
                    mgr.record_activity(
                        ActivityLevel::Warning,
                        t("dcache.source_tag"),
                        tf("alog.ev.disk_cache_degraded", &[("reason", detail)]),
                    );
                    mgr.push_notice_with_url(
                        t("notice.disk_cache_degraded_title"),
                        t("notice.disk_cache_degraded_body"),
                        NoticeLevel::Warning,
                        Some(velomount_disk_cache_guide_url(Some("external-ssd"))),
                    );
                }
                refresh_disk_cache_wnd_if_open();
                mgr.post_ui_update();
            }
        })
    }

    /// Lazily opens or returns the shared global L2 SSD block cache if enabled in settings.
    pub fn ensure_disk_cache_handle(self: &Arc<Self>) -> Option<Arc<DiskBlockCache>> {
        let mut cfg_snapshot = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !guard.config.disk_cache.enabled {
                return None;
            }
            if let Some(ref existing) = guard.disk_cache {
                return Some(existing.clone());
            }
            guard.config.disk_cache.clone()
        };

        let cache_dir = {
            let raw = cfg_snapshot.cache_dir.trim();
            if raw.is_empty() {
                default_disk_cache_dir()
            } else {
                PathBuf::from(raw)
            }
        };
        let (cipher_mode, master_key, key_generated) = if cfg_snapshot.encrypt_blocks {
            match cfg_snapshot.ensure_or_decrypt_master_key() {
                Ok((mk, generated)) => (DiskCacheCipherMode::Auto, Some(mk), generated),
                Err(e) => {
                    self.record_activity(
                        ActivityLevel::Error,
                        t("dcache.source_tag"),
                        tf("alog.ev.disk_cache_error", &[("error", e.as_str())]),
                    );
                    return None;
                }
            }
        } else {
            (DiskCacheCipherMode::Off, None, false)
        };

        if key_generated {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.config.disk_cache.encrypted_master_key_hex =
                cfg_snapshot.encrypted_master_key_hex.clone();
            let _ = guard.save_config();
        }

        let max_gib = cfg_snapshot.max_size_gib.clamp(1, 1024);
        let min_free_gib = cfg_snapshot.min_free_gib.min(256);
        let core_cfg = DiskCacheConfig {
            cache_dir,
            max_bytes: max_gib * 1024 * 1024 * 1024,
            preset: cfg_snapshot.preset.into(),
            cipher_mode,
            master_key,
            min_free_space_ratio: 0.10,
            min_free_space_bytes: min_free_gib * 1024 * 1024 * 1024,
            on_health_change: Some(self.make_disk_cache_health_hook()),
            ..DiskCacheConfig::default()
        };

        match DiskBlockCache::open_resilient(core_cfg) {
            Ok(handle) => {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if !guard.config.disk_cache.enabled {
                    drop(guard);
                    handle.shutdown();
                    return None;
                }
                if let Some(ref existing) = guard.disk_cache {
                    let ret = existing.clone();
                    drop(guard);
                    handle.shutdown();
                    return Some(ret);
                }
                guard.disk_cache = Some(handle.clone());
                Some(handle)
            }
            Err(e) => {
                let msg = e.to_string();
                self.record_activity(
                    ActivityLevel::Error,
                    t("dcache.source_tag"),
                    tf("alog.ev.disk_cache_error", &[("error", msg.as_str())]),
                );
                None
            }
        }
    }

    /// Returns live L2 SSD cache telemetry if enabled (lazily opens when `open_if_enabled` is true).
    pub fn disk_cache_stats(self: &Arc<Self>, open_if_enabled: bool) -> Option<DiskCacheStats> {
        let handle = if open_if_enabled {
            self.ensure_disk_cache_handle()
        } else {
            self.inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .disk_cache
                .clone()
        };
        handle.map(|h| h.stats())
    }

    /// Saves updated global L2 SSD cache settings and reloads the shared pool handle.
    /// Returns `Ok(has_active_mounts)` so the UI can remind the user that running drives
    /// will pick up the updated cache handle on reconnect.
    pub fn update_disk_cache_config(
        self: &Arc<Self>,
        mut next_cfg: DiskCacheAppConfig,
    ) -> Result<bool, String> {
        next_cfg.cache_dir = next_cfg.cache_dir.trim().to_string();
        if next_cfg.cache_dir.is_empty() {
            next_cfg.cache_dir = default_disk_cache_dir().to_string_lossy().into_owned();
        }
        next_cfg.max_size_gib = next_cfg.max_size_gib.clamp(1, 1024);
        next_cfg.min_free_gib = next_cfg.min_free_gib.min(256);

        let (old_handle, has_active_mounts) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            // Preserve existing DPAPI-encrypted master key so toggling other fields does not rotate it
            if next_cfg.encrypted_master_key_hex.is_empty() {
                next_cfg.encrypted_master_key_hex =
                    guard.config.disk_cache.encrypted_master_key_hex.clone();
            }
            if next_cfg.enabled && next_cfg.encrypt_blocks {
                let _ = next_cfg.ensure_or_decrypt_master_key()?;
            }
            guard.config.disk_cache = next_cfg.clone();
            guard.save_config()?;
            let prev = guard.disk_cache.take();
            let active = !guard.active_hosts.is_empty();
            (prev, active)
        };

        if let Some(prev) = old_handle {
            // Note: existing mounted drives keep their Arc<DiskBlockCache> until unmount;
            // flushing here ensures index.vmeta is safely persisted before opening the new handle.
            prev.flush_blocking();
        }
        if next_cfg.enabled {
            let _ = self.ensure_disk_cache_handle();
        }
        refresh_disk_cache_wnd_if_open();
        self.post_ui_update();
        Ok(has_active_mounts)
    }

    /// Clears all persisted L2 SSD slab files and resets the S3-FIFO index.
    pub fn clear_disk_cache_blocking(self: &Arc<Self>) -> Result<(), String> {
        let existing = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .disk_cache
            .clone();
        if let Some(dc) = existing {
            dc.clear_all_blocking();
        } else {
            let dir_str = self.disk_cache_config().cache_dir;
            let dir = PathBuf::from(dir_str.trim());
            if dir.is_dir() {
                if let Ok(entries) = std::fs::read_dir(&dir) {
                    for ent in entries.flatten() {
                        let name = ent.file_name();
                        let s = name.to_string_lossy();
                        if s.ends_with(".vcache") || s == "index.vmeta" || s == "index.vmeta.tmp" {
                            let _ = std::fs::remove_file(ent.path());
                        }
                    }
                }
            }
        }
        self.record_activity(
            ActivityLevel::Info,
            t("dcache.source_tag"),
            t("alog.ev.disk_cache_cleared"),
        );
        refresh_disk_cache_wnd_if_open();
        Ok(())
    }

    /// Probes for a reconnected external/Thunderbolt SSD when L2 cache is degraded.
    pub fn try_recover_disk_cache(&self) -> bool {
        let existing = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .disk_cache
            .clone();
        let ok = existing.is_some_and(|dc| dc.try_recover_now());
        if ok {
            refresh_disk_cache_wnd_if_open();
        }
        ok
    }

    /// Returns the user's custom shared-file-lock display name (empty means OS `USERNAME@COMPUTERNAME`).
    pub fn lock_owner_name(&self) -> String {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .lock_owner_name
            .clone()
    }

    /// Returns the effective display label shown to teammates for shared file locks.
    pub fn effective_lock_owner_label(&self) -> String {
        let custom = self.lock_owner_name();
        if custom.trim().is_empty() {
            velomount_core::default_lock_owner_label()
        } else {
            custom.trim().to_string()
        }
    }

    /// Persists an optional custom display name for shared file locks (empty reverts to OS default).
    pub fn set_lock_owner_name(&self, name: &str) -> Result<(), String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.config.lock_owner_name = name.trim().to_string();
        guard.save_config()
    }

    /// Exports all saved profiles to a secret-free shareable JSON template file.
    pub fn export_profiles_to_file(&self, path: &std::path::Path) -> Result<usize, String> {
        let profiles = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .profiles
            .clone();
        export_profiles_to_json_file(&profiles, path)
    }

    /// Imports sanitized profile templates from a JSON file and saves them cleanly.
    pub fn import_profiles_from_file(&self, path: &std::path::Path) -> Result<usize, String> {
        let mut imported = import_profiles_from_json_file(path)?;
        if imported.is_empty() {
            return Ok(0);
        }
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        for p in &mut imported {
            let letter = p.drive_letter.trim();
            if !letter.is_empty() && letter != "*" {
                let clash = guard
                    .config
                    .profiles
                    .iter()
                    .any(|e| e.drive_letter.eq_ignore_ascii_case(letter));
                if clash {
                    p.drive_letter = String::from("*");
                }
            }
            guard.config.profiles.push(p.clone());
        }
        let count = imported.len();
        guard.save_config()?;
        drop(guard);
        self.post_ui_update();
        Ok(count)
    }

    pub fn push_notice(
        &self,
        title: impl Into<String>,
        body: impl Into<String>,
        level: NoticeLevel,
    ) {
        self.push_notice_with_url(title, body, level, None);
    }

    pub fn push_notice_with_url(
        &self,
        title: impl Into<String>,
        body: impl Into<String>,
        level: NoticeLevel,
        action_url: Option<String>,
    ) {
        let hwnd = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mode = guard.config.effective_notification_mode();
            let allowed = match level {
                NoticeLevel::Info => mode.allows_info(),
                NoticeLevel::Warning | NoticeLevel::Error => mode.allows_warning_or_error(),
            };
            if !allowed {
                return;
            }
            if guard.pending_notices.len() >= 16 {
                guard.pending_notices.pop_front();
            }
            guard.pending_notices.push_back(TrayNotice {
                title: title.into(),
                body: body.into(),
                level,
                action_url,
            });
            guard.notify_hwnd
        };
        if hwnd != 0 {
            unsafe {
                let _ = PostMessageW(hwnd, WM_APP_NOTIFICATION, 0, 0);
            }
        }
    }

    pub fn drain_notices(&self) -> Vec<TrayNotice> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.pending_notices.drain(..).collect()
    }

    pub fn drain_tls_prompts(&self) -> Vec<PendingTlsPrompt> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.pending_tls_prompts.drain(..).collect()
    }

    fn enqueue_tls_prompt(&self, prompt: PendingTlsPrompt) {
        let hwnd = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !guard
                .pending_tls_prompts
                .iter()
                .any(|p| p.profile_id == prompt.profile_id)
            {
                guard.pending_tls_prompts.push_back(prompt);
            }
            guard.notify_hwnd
        };
        if hwnd != 0 {
            unsafe {
                let _ = PostMessageW(hwnd, WM_APP_TLS_PROMPT, 0, 0);
            }
        }
    }

    pub fn set_last_notice_url(&self, url: Option<String>) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_notice_url = url;
    }

    pub fn take_last_notice_url(&self) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_notice_url
            .take()
    }

    fn post_ui_update(&self) {
        let hwnd = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .notify_hwnd;
        if hwnd != 0 {
            unsafe {
                let _ = PostMessageW(hwnd, WM_APP_MOUNT_UPDATED, 0, 0);
            }
        }
    }

    /// Returns a snapshot of `(DriveProfile, MountState)` for rendering menus or lists.
    pub fn snapshot(&self) -> Vec<(DriveProfile, MountState)> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .config
            .profiles
            .iter()
            .map(|p| {
                let st = guard
                    .states
                    .get(&p.id)
                    .cloned()
                    .unwrap_or(MountState::Stopped);
                (p.clone(), st)
            })
            .collect()
    }

    pub fn active_mount_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .active_hosts
            .len()
    }

    pub fn upsert_profile(&self, mut profile: DriveProfile) -> Result<(), String> {
        profile.auto_mount_delay_secs = clamp_auto_mount_delay_secs(profile.auto_mount_delay_secs);
        let mut notify_wait = false;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !profile.auto_mount
            && matches!(guard.states.get(&profile.id), Some(MountState::Waiting { .. }))
        {
            guard.bump_wait_generation(&profile.id);
            guard.states.insert(profile.id.clone(), MountState::Stopped);
            notify_wait = true;
        }
        if let Some(existing) = guard
            .config
            .profiles
            .iter_mut()
            .find(|p| p.id == profile.id)
        {
            *existing = profile;
        } else {
            guard.config.profiles.push(profile);
        }
        let res = guard.save_config();
        drop(guard);
        if notify_wait {
            self.wait_cv.notify_all();
            self.post_ui_update();
        }
        res
    }

    pub fn delete_profile(&self, profile_id: &str) -> Result<(), String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.active_hosts.contains_key(profile_id) {
            return Err(String::from(t("err.delete_mounted")));
        }
        guard.bump_wait_generation(profile_id);
        guard.config.profiles.retain(|p| p.id != profile_id);
        guard.states.remove(profile_id);
        let res = guard.save_config();
        drop(guard);
        self.wait_cv.notify_all();
        res
    }

    /// Cancels a pending delayed auto-mount or boot-retry countdown for `profile_id`,
    /// returning `true` if a waiting operation was cancelled.
    pub fn cancel_pending_auto_mount(&self, profile_id: &str) -> bool {
        let pname_opt = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !matches!(
                guard.states.get(profile_id),
                Some(MountState::Waiting { .. })
            ) {
                return false;
            }
            guard.bump_wait_generation(profile_id);
            guard
                .states
                .insert(profile_id.to_string(), MountState::Stopped);
            let pname = guard
                .config
                .profiles
                .iter()
                .find(|p| p.id == profile_id)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| profile_id.to_string());
            Some(pname)
        };
        self.wait_cv.notify_all();
        if let Some(pname) = pname_opt {
            self.record_activity(ActivityLevel::Info, pname, t("alog.ev.wait_cancelled"));
            self.post_ui_update();
            true
        } else {
            false
        }
    }

    pub fn duplicate_profile(&self, profile_id: &str) -> Result<DriveProfile, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let src = guard
            .config
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| String::from(t("err.duplicate_not_found")))?;
        let copy = src.duplicate_with_new_id();
        guard.config.profiles.push(copy.clone());
        guard.save_config()?;
        drop(guard);
        self.post_ui_update();
        Ok(copy)
    }

    /// Reorders `config.profiles` by moving `from_idx` to `to_idx` and persists `profiles.json`.
    pub fn reorder_profile(&self, from_idx: usize, to_idx: usize) -> Result<bool, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !reorder_profiles_vec(&mut guard.config.profiles, from_idx, to_idx) {
            return Ok(false);
        }
        guard.save_config()?;
        drop(guard);
        self.post_ui_update();
        Ok(true)
    }

    /// Moves `profile_id` up (`delta = -1`) or down (`delta = 1`) in `config.profiles`,
    /// returning `Ok(Some(new_index))` when moved.
    pub fn move_profile_by_id(
        &self,
        profile_id: &str,
        delta: isize,
    ) -> Result<Option<usize>, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(new_idx) = move_profile_in_vec(&mut guard.config.profiles, profile_id, delta)
        else {
            return Ok(None);
        };
        guard.save_config()?;
        drop(guard);
        self.post_ui_update();
        Ok(Some(new_idx))
    }

    /// Starts asynchronous mounts for all currently stopped/errored profiles.
    pub fn connect_all_stopped_async(self: &Arc<Self>) -> usize {
        let ids: Vec<String> = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .config
                .profiles
                .iter()
                .filter(|p| {
                    !guard.active_hosts.contains_key(&p.id)
                        && !matches!(
                            guard.states.get(&p.id),
                            Some(MountState::Connecting | MountState::Unmounting)
                        )
                })
                .map(|p| p.id.clone())
                .collect()
        };
        let count = ids.len();
        for id in ids {
            self.start_mount_async(&id);
        }
        count
    }

    /// Starts asynchronous unmounts for all currently mounted profiles and cancels any pending
    /// delayed auto-mount waits.
    pub fn disconnect_all_mounted_async(self: &Arc<Self>) -> usize {
        let (mounted_ids, waiting_ids): (Vec<String>, Vec<String>) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mounted = guard
                .config
                .profiles
                .iter()
                .filter(|p| guard.active_hosts.contains_key(&p.id))
                .map(|p| p.id.clone())
                .collect();
            let waiting = guard
                .config
                .profiles
                .iter()
                .filter(|p| {
                    matches!(guard.states.get(&p.id), Some(MountState::Waiting { .. }))
                })
                .map(|p| p.id.clone())
                .collect();
            (mounted, waiting)
        };
        let count = mounted_ids.len() + waiting_ids.len();
        for id in waiting_ids {
            self.cancel_pending_auto_mount(&id);
        }
        for id in mounted_ids {
            self.start_unmount_async(&id);
        }
        count
    }

    /// Starts mounting `profile_id` asynchronously from an explicit user action (allows
    /// interactive YES/NO TLS certificate fingerprint confirmation on the UI thread).
    pub fn start_mount_async(self: &Arc<Self>, profile_id: &str) {
        self.start_mount_async_inner(profile_id, true);
    }

    /// Starts mounting `profile_id` asynchronously in non-interactive background mode
    /// (e.g. Windows logon `auto_mount` — never blocks on modal popups; notifies via tray).
    pub fn start_mount_background_async(self: &Arc<Self>, profile_id: &str) {
        self.start_mount_async_inner(profile_id, false);
    }

    fn wait_interruptible_secs(
        &self,
        profile_id: &str,
        wait_gen: u64,
        total_secs: u16,
        retry_attempt: u8,
    ) -> bool {
        if total_secs == 0 {
            return true;
        }
        #[cfg(test)]
        let tick = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.wait_tick_duration
        };
        #[cfg(not(test))]
        let tick = Duration::from_secs(1);

        for rem in (1..=total_secs).rev() {
            let notify_ui = {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                if guard.shutting_down
                    || guard.wait_generations.get(profile_id).copied() != Some(wait_gen)
                {
                    return false;
                }
                guard.states.insert(
                    profile_id.to_string(),
                    MountState::Waiting {
                        remaining_secs: rem,
                        retry_attempt,
                    },
                );
                // Always post on initial entry (`rem == total_secs`), and on subsequent 1s ticks
                // only when the Settings/Dashboard window is actually open (0 idle tray churn).
                rem == total_secs || crate::settings_wnd::settings_window_hwnd() != 0
            };
            if notify_ui {
                self.post_ui_update();
            }

            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let (guard, _timeout_res) = self
                .wait_cv
                .wait_timeout_while(guard, tick, |g| {
                    !g.shutting_down
                        && g.wait_generations.get(profile_id).copied() == Some(wait_gen)
                })
                .unwrap_or_else(|e| e.into_inner());
            if guard.shutting_down
                || guard.wait_generations.get(profile_id).copied() != Some(wait_gen)
            {
                return false;
            }
        }
        true
    }

    fn start_mount_async_inner(self: &Arc<Self>, profile_id: &str, interactive: bool) {
        let (prof_id, initial_name, initial_delay_secs, wait_gen, superseded_wait) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.shutting_down
                || guard.active_hosts.contains_key(profile_id)
                || matches!(
                    guard.states.get(profile_id),
                    Some(MountState::Connecting | MountState::Unmounting)
                )
            {
                return;
            }
            let was_waiting = matches!(
                guard.states.get(profile_id),
                Some(MountState::Waiting { .. })
            );
            // Background auto-mount must not duplicate an already-waiting background worker,
            // whereas an explicit interactive user click immediately supersedes any pending wait!
            if was_waiting && !interactive {
                return;
            }
            let Some(prof) = guard
                .config
                .profiles
                .iter()
                .find(|p| p.id == profile_id)
                .cloned()
            else {
                return;
            };
            let gen = guard.bump_wait_generation(&prof.id);
            let delay_secs = if interactive {
                0
            } else {
                clamp_auto_mount_delay_secs(prof.auto_mount_delay_secs)
            };
            if delay_secs > 0 {
                guard.states.insert(
                    prof.id.clone(),
                    MountState::Waiting {
                        remaining_secs: delay_secs,
                        retry_attempt: 0,
                    },
                );
            } else {
                guard
                    .states
                    .insert(prof.id.clone(), MountState::Connecting);
            }
            (prof.id, prof.name, delay_secs, gen, was_waiting)
        };
        if superseded_wait {
            self.wait_cv.notify_all();
        }
        if initial_delay_secs > 0 {
            self.record_activity(
                ActivityLevel::Info,
                initial_name,
                tf(
                    "alog.ev.wait_delay",
                    &[("secs", &initial_delay_secs.to_string())],
                ),
            );
        }
        self.post_ui_update();

        let mgr = self.clone();
        std::thread::Builder::new()
            .name(format!("velomount-connect-{prof_id}"))
            .spawn(move || {
                if initial_delay_secs > 0
                    && !mgr.wait_interruptible_secs(&prof_id, wait_gen, initial_delay_secs, 0)
                {
                    return;
                }

                let max_attempts = if interactive {
                    1usize
                } else {
                    1 + BOOT_RETRY_BACKOFF_SECS.len()
                };

                for attempt in 0..max_attempts {
                    // Re-fetch the latest saved profile and reserve share_tag right before
                    // actually connecting (so edits during wait are honored cleanly).
                    let (profile, lock_owner_override, share_tag) = {
                        let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                        if guard.shutting_down
                            || guard.wait_generations.get(&prof_id).copied() != Some(wait_gen)
                        {
                            return;
                        }
                        if guard.active_hosts.contains_key(&prof_id) {
                            return;
                        }
                        let Some(prof) = guard
                            .config
                            .profiles
                            .iter()
                            .find(|p| p.id == prof_id)
                            .cloned()
                        else {
                            guard.states.remove(&prof_id);
                            return;
                        };
                        let owner = guard.config.lock_owner_name.clone();
                        let tag = guard.reserve_unique_share_tag(&prof.id, &prof);
                        guard
                            .states
                            .insert(prof.id.clone(), MountState::Connecting);
                        (prof, owner, tag)
                    };
                    mgr.post_ui_update();

                    #[cfg(test)]
                    let test_hook = {
                        let guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                        guard.test_mount_hook.clone()
                    };

                    let res = {
                        #[cfg(test)]
                        if let Some(hook) = test_hook {
                            hook(&profile)
                        } else {
                            let upload_ok_hook = mgr.make_upload_success_hook(profile.name.clone());
                            let upload_hook = mgr.make_upload_error_hook(profile.name.clone());
                            let conflict_hook =
                                mgr.make_upload_conflict_hook(profile.name.clone());
                            let crash_recovery_hook =
                                mgr.make_crash_recovery_hook(profile.name.clone());
                            let lock_hook = mgr.make_file_lock_notice_hook(profile.name.clone());
                            let od_refresh_hook = mgr.make_onedrive_refresh_hook(profile.id.clone());
                            let disk_cache = if profile.use_disk_cache
                                && profile.backend_kind != ProfileBackendKind::LocalFolder
                            {
                                mgr.ensure_disk_cache_handle()
                            } else {
                                None
                            };
                            build_and_mount_profile(
                                &profile,
                                Some(upload_ok_hook),
                                Some(upload_hook),
                                Some(conflict_hook),
                                Some(crash_recovery_hook),
                                Some(lock_hook),
                                Some(od_refresh_hook),
                                disk_cache,
                                &lock_owner_override,
                                &share_tag,
                                true,
                            )
                        }
                        #[cfg(not(test))]
                        {
                            let upload_ok_hook = mgr.make_upload_success_hook(profile.name.clone());
                            let upload_hook = mgr.make_upload_error_hook(profile.name.clone());
                            let conflict_hook =
                                mgr.make_upload_conflict_hook(profile.name.clone());
                            let crash_recovery_hook =
                                mgr.make_crash_recovery_hook(profile.name.clone());
                            let lock_hook = mgr.make_file_lock_notice_hook(profile.name.clone());
                            let od_refresh_hook = mgr.make_onedrive_refresh_hook(profile.id.clone());
                            let disk_cache = if profile.use_disk_cache
                                && profile.backend_kind != ProfileBackendKind::LocalFolder
                            {
                                mgr.ensure_disk_cache_handle()
                            } else {
                                None
                            };
                            build_and_mount_profile(
                                &profile,
                                Some(upload_ok_hook),
                                Some(upload_hook),
                                Some(conflict_hook),
                                Some(crash_recovery_hook),
                                Some(lock_hook),
                                Some(od_refresh_hook),
                                disk_cache,
                                &lock_owner_override,
                                &share_tag,
                                true,
                            )
                        }
                    };

                    let (proto_tag, _, _, _) = backend_visual_spec(profile.backend_kind, true);
                    match res {
                        Ok((drive, handle)) => {
                            let cancelled_handle = {
                                let mut guard =
                                    mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                                if guard.shutting_down
                                    || guard.wait_generations.get(&prof_id).copied()
                                        != Some(wait_gen)
                                {
                                    guard.active_share_tags.remove(&prof_id);
                                    Some(handle)
                                } else {
                                    let nh = guard.notify_hwnd;
                                    handle.trigger_volume_space_refresh_async(nh, false);
                                    guard.active_hosts.insert(profile.id.clone(), handle);
                                    guard.states.insert(
                                        profile.id.clone(),
                                        MountState::Mounted {
                                            drive: drive.clone(),
                                        },
                                    );
                                    None
                                }
                            };
                            if let Some(h) = cancelled_handle {
                                h.flush_and_unmount();
                                drop(h);
                                return;
                            }
                            let ro_note = if profile.read_only {
                                t("notice.ro_suffix")
                            } else {
                                ""
                            };
                            mgr.record_activity(
                                ActivityLevel::Success,
                                profile.name.clone(),
                                tf(
                                    "alog.ev.mount_ok",
                                    &[("drive", drive.as_str()), ("proto", proto_tag)],
                                ),
                            );
                            mgr.post_ui_update();
                            mgr.push_notice(
                                String::from(t("notice.mount_ok_title")),
                                tf(
                                    "notice.mount_ok_body",
                                    &[
                                        ("name", profile.name.as_str()),
                                        ("drive", drive.as_str()),
                                        ("ro", ro_note),
                                    ],
                                ),
                                NoticeLevel::Info,
                            );
                            return;
                        }
                        Err(fail) => {
                            let cancelled = {
                                let mut guard =
                                    mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                                guard.active_share_tags.remove(&profile.id);
                                guard.shutting_down
                                    || guard.wait_generations.get(&prof_id).copied()
                                        != Some(wait_gen)
                            };
                            if cancelled {
                                return;
                            }

                            // Non-interactive boot auto-mount: silently retry transient readiness
                            // errors (`3s -> 6s -> 12s`) with ZERO intermediate tray error notices.
                            if !interactive && fail.retryable_on_boot {
                                if let Some(&backoff_secs) = BOOT_RETRY_BACKOFF_SECS.get(attempt) {
                                    let next_attempt = (attempt + 1) as u8;
                                    mgr.record_activity(
                                        ActivityLevel::Info,
                                        profile.name.clone(),
                                        tf(
                                            "alog.ev.mount_retry",
                                            &[
                                                ("attempt", &next_attempt.to_string()),
                                                (
                                                    "max",
                                                    &BOOT_RETRY_BACKOFF_SECS.len().to_string(),
                                                ),
                                                ("secs", &backoff_secs.to_string()),
                                                ("error", fail.message.as_str()),
                                            ],
                                        ),
                                    );
                                    if !mgr.wait_interruptible_secs(
                                        &prof_id,
                                        wait_gen,
                                        backoff_secs,
                                        next_attempt,
                                    ) {
                                        return;
                                    }
                                    continue;
                                }
                            }

                            let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                            if guard.shutting_down
                                || guard.wait_generations.get(&prof_id).copied() != Some(wait_gen)
                            {
                                return;
                            }
                            let mut pending_tls_prompt: Option<PendingTlsPrompt> = None;
                            let (notice, log_ev) = if interactive {
                                if let Some(rej) =
                                    fail.tls_rejection.filter(is_promptable_tls_rejection)
                                {
                                    guard
                                        .states
                                        .insert(profile.id.clone(), MountState::Stopped);
                                    pending_tls_prompt = Some(PendingTlsPrompt {
                                        profile_id: profile.id.clone(),
                                        profile_name: profile.name.clone(),
                                        rejection: rej,
                                    });
                                    (
                                        None,
                                        (
                                            ActivityLevel::Warning,
                                            tf(
                                                "alog.ev.mount_fail",
                                                &[("error", fail.message.as_str())],
                                            ),
                                        ),
                                    )
                                } else {
                                    guard.states.insert(
                                        profile.id.clone(),
                                        MountState::Error(fail.message.clone()),
                                    );
                                    (
                                        Some((
                                            String::from(t("notice.mount_fail_title")),
                                            tf(
                                                "notice.mount_fail_body",
                                                &[
                                                    ("name", profile.name.as_str()),
                                                    ("error", fail.message.as_str()),
                                                ],
                                            ),
                                            NoticeLevel::Error,
                                        )),
                                        (
                                            ActivityLevel::Error,
                                            tf(
                                                "alog.ev.mount_fail",
                                                &[("error", fail.message.as_str())],
                                            ),
                                        ),
                                    )
                                }
                            } else {
                                guard.states.insert(
                                    profile.id.clone(),
                                    MountState::Error(fail.message.clone()),
                                );
                                (
                                    Some((
                                        String::from(t("notice.mount_fail_title")),
                                        tf(
                                            "notice.mount_fail_body",
                                            &[
                                                ("name", profile.name.as_str()),
                                                ("error", fail.message.as_str()),
                                            ],
                                        ),
                                        NoticeLevel::Error,
                                    )),
                                    (
                                        ActivityLevel::Error,
                                        tf(
                                            "alog.ev.mount_fail",
                                            &[("error", fail.message.as_str())],
                                        ),
                                    ),
                                )
                            };
                            drop(guard);
                            mgr.record_activity(log_ev.0, profile.name.clone(), log_ev.1);
                            mgr.post_ui_update();
                            if let Some(prompt) = pending_tls_prompt {
                                mgr.enqueue_tls_prompt(prompt);
                            } else if let Some((title, body, level)) = notice {
                                mgr.push_notice(title, body, level);
                            }
                            return;
                        }
                    }
                }
            })
            .ok();
    }

    fn make_upload_success_hook(self: &Arc<Self>, profile_name: String) -> UploadSuccessHook {
        let weak_mgr = Arc::downgrade(self);
        Arc::new(move |remote_path, size_bytes| {
            let leaf = remote_path.rsplit('/').next().unwrap_or(remote_path);
            if is_velolock_filename(leaf) || is_app_lock_rel_path(remote_path) {
                return;
            }
            if let Some(mgr) = weak_mgr.upgrade() {
                let sz_str = format_human_bytes(size_bytes);
                mgr.record_activity(
                    ActivityLevel::Success,
                    profile_name.clone(),
                    tf(
                        "alog.ev.upload_ok",
                        &[("path", remote_path), ("size", sz_str.as_str())],
                    ),
                );
            }
        })
    }

    fn make_upload_error_hook(self: &Arc<Self>, profile_name: String) -> UploadErrorHook {
        let weak_mgr = Arc::downgrade(self);
        Arc::new(move |remote_path, err| {
            if let Some(mgr) = weak_mgr.upgrade() {
                let err_str = err.to_string();
                mgr.record_activity(
                    ActivityLevel::Error,
                    profile_name.clone(),
                    tf(
                        "alog.ev.upload_fail",
                        &[("path", remote_path), ("error", err_str.as_str())],
                    ),
                );
                mgr.push_notice(
                    t("notice.upload_fail_title"),
                    tf(
                        "notice.upload_fail_body",
                        &[
                            ("name", profile_name.as_str()),
                            ("path", remote_path),
                            ("error", err_str.as_str()),
                        ],
                    ),
                    NoticeLevel::Warning,
                );
            }
        })
    }

    fn make_upload_conflict_hook(self: &Arc<Self>, profile_name: String) -> UploadConflictHook {
        let weak_mgr = Arc::downgrade(self);
        Arc::new(move |orig_path, backup_path, _reason| {
            if let Some(mgr) = weak_mgr.upgrade() {
                let orig_name = orig_path.rsplit('/').next().unwrap_or(orig_path);
                let backup_name = backup_path.rsplit('/').next().unwrap_or(backup_path);
                mgr.record_activity(
                    ActivityLevel::Warning,
                    profile_name.clone(),
                    tf(
                        "alog.ev.conflict_backup",
                        &[("file", orig_name), ("backup", backup_name)],
                    ),
                );
                mgr.push_notice_with_url(
                    t("notice.conflict_backup_title"),
                    tf(
                        "notice.conflict_backup_body",
                        &[
                            ("name", profile_name.as_str()),
                            ("file", orig_name),
                            ("backup", backup_name),
                        ],
                    ),
                    NoticeLevel::Warning,
                    Some(velomount_file_lock_guide_url(Some("conflict-backup"))),
                );
            }
        })
    }

    fn make_crash_recovery_hook(self: &Arc<Self>, profile_name: String) -> CrashRecoveryHook {
        let weak_mgr = Arc::downgrade(self);
        Arc::new(move |recovery_dir, count| {
            if let Some(mgr) = weak_mgr.upgrade() {
                let dir_str = recovery_dir.to_string_lossy().into_owned();
                let cnt_str = count.to_string();
                mgr.record_activity(
                    ActivityLevel::Warning,
                    profile_name.clone(),
                    tf(
                        "alog.ev.crash_recovery",
                        &[("count", cnt_str.as_str()), ("dir", dir_str.as_str())],
                    ),
                );
                mgr.push_notice_with_url(
                    t("notice.crash_recovery_title"),
                    tf(
                        "notice.crash_recovery_body",
                        &[("name", profile_name.as_str()), ("count", cnt_str.as_str())],
                    ),
                    NoticeLevel::Warning,
                    Some(dir_str),
                );
            }
        })
    }

    fn make_file_lock_notice_hook(self: &Arc<Self>, profile_name: String) -> FileLockNoticeHook {
        let weak_mgr = Arc::downgrade(self);
        Arc::new(move |remote_path, owner| {
            if let Some(mgr) = weak_mgr.upgrade() {
                let file_name = remote_path.rsplit('/').next().unwrap_or(remote_path);
                let safe_owner = sanitize_remote_lock_owner(owner);
                mgr.record_activity(
                    ActivityLevel::Info,
                    profile_name.clone(),
                    tf(
                        "alog.ev.locked_readonly",
                        &[("file", file_name), ("owner", safe_owner.as_str())],
                    ),
                );
                mgr.push_notice_with_url(
                    t("notice.file_locked_title"),
                    tf(
                        "notice.file_locked_body",
                        &[
                            ("name", profile_name.as_str()),
                            ("file", file_name),
                            ("owner", safe_owner.as_str()),
                        ],
                    ),
                    NoticeLevel::Info,
                    Some(velomount_file_lock_guide_url(Some("locked-readonly"))),
                );
            }
        })
    }

    fn make_onedrive_refresh_hook(
        self: &Arc<Self>,
        profile_id: String,
    ) -> RefreshTokenRotatedHook {
        let weak_mgr = Arc::downgrade(self);
        Arc::new(move |new_rt| {
            if let Some(mgr) = weak_mgr.upgrade() {
                let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(prof) = guard
                    .config
                    .profiles
                    .iter_mut()
                    .find(|p| p.id == profile_id)
                {
                    if prof
                        .set_oauth_refresh_token_plaintext(new_rt.expose())
                        .is_ok()
                    {
                        let _ = guard.save_config();
                    }
                }
            }
        })
    }

    /// Synchronously mounts `profile_id` (used for `--self-test` deterministic verification).
    pub fn mount_blocking(self: &Arc<Self>, profile_id: &str) -> Result<String, String> {
        let (profile, lock_owner_override, share_tag) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.active_hosts.contains_key(profile_id) {
                return Err(String::from("already mounted"));
            }
            let prof = guard
                .config
                .profiles
                .iter()
                .find(|p| p.id == profile_id)
                .cloned()
                .ok_or_else(|| String::from("profile not found"))?;
            let owner = guard.config.lock_owner_name.clone();
            let share_tag = guard.reserve_unique_share_tag(&prof.id, &prof);
            guard
                .states
                .insert(prof.id.clone(), MountState::Connecting);
            (prof, owner, share_tag)
        };

        let upload_ok_hook = self.make_upload_success_hook(profile.name.clone());
        let upload_hook = self.make_upload_error_hook(profile.name.clone());
        let conflict_hook = self.make_upload_conflict_hook(profile.name.clone());
        let crash_recovery_hook = self.make_crash_recovery_hook(profile.name.clone());
        let lock_hook = self.make_file_lock_notice_hook(profile.name.clone());
        let od_refresh_hook = self.make_onedrive_refresh_hook(profile.id.clone());
        let disk_cache = if profile.use_disk_cache
            && profile.backend_kind != ProfileBackendKind::LocalFolder
        {
            self.ensure_disk_cache_handle()
        } else {
            None
        };
        let (proto_tag, _, _, _) = backend_visual_spec(profile.backend_kind, true);
        let prof_name = profile.name.clone();
        match build_and_mount_profile(
            &profile,
            Some(upload_ok_hook),
            Some(upload_hook),
            Some(conflict_hook),
            Some(crash_recovery_hook),
            Some(lock_hook),
            Some(od_refresh_hook),
            disk_cache,
            &lock_owner_override,
            &share_tag,
            false,
        ) {
            Ok((drive, handle)) => {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.active_hosts.insert(profile.id.clone(), handle);
                guard.states.insert(
                    profile.id,
                    MountState::Mounted {
                        drive: drive.clone(),
                    },
                );
                drop(guard);
                self.record_activity(
                    ActivityLevel::Success,
                    prof_name,
                    tf(
                        "alog.ev.mount_ok",
                        &[("drive", drive.as_str()), ("proto", proto_tag)],
                    ),
                );
                self.post_ui_update();
                Ok(drive)
            }
            Err(fail) => {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.active_share_tags.remove(&profile.id);
                guard
                    .states
                    .insert(profile.id, MountState::Error(fail.message.clone()));
                drop(guard);
                self.record_activity(
                    ActivityLevel::Error,
                    prof_name,
                    tf("alog.ev.mount_fail", &[("error", fail.message.as_str())]),
                );
                self.post_ui_update();
                Err(fail.message)
            }
        }
    }

    /// Starts unmounting `profile_id` asynchronously on a background worker thread.
    pub fn start_unmount_async(self: &Arc<Self>, profile_id: &str) {
        let (handle, prof_name) = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(h) = guard.active_hosts.remove(profile_id) else {
                let was_waiting = matches!(
                    guard.states.get(profile_id),
                    Some(MountState::Waiting { .. })
                );
                guard.bump_wait_generation(profile_id);
                guard.active_share_tags.remove(profile_id);
                guard
                    .states
                    .insert(profile_id.to_string(), MountState::Stopped);
                drop(guard);
                if was_waiting {
                    self.wait_cv.notify_all();
                    self.post_ui_update();
                }
                return;
            };
            let pname = guard
                .config
                .profiles
                .iter()
                .find(|p| p.id == profile_id)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| profile_id.to_string());
            guard
                .states
                .insert(profile_id.to_string(), MountState::Unmounting);
            (h, pname)
        };
        self.post_ui_update();

        let id_owned = profile_id.to_string();
        let mgr = self.clone();
        std::thread::Builder::new()
            .name(format!("velomount-unmount-{id_owned}"))
            .spawn(move || {
                handle.flush_and_unmount();
                drop(handle);
                {
                    let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                    guard.active_share_tags.remove(&id_owned);
                    guard.states.insert(id_owned, MountState::Stopped);
                }
                mgr.record_activity(ActivityLevel::Info, prof_name, t("alog.ev.unmounted"));
                mgr.post_ui_update();
            })
            .ok();
    }

    /// Gracefully flushes & disconnects an active mount and immediately reconnects it using
    /// the latest saved profile settings (1-click "Save & Reconnect").
    pub fn restart_mount_async(self: &Arc<Self>, profile_id: &str) {
        let handle_opt = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(
                guard.states.get(profile_id),
                Some(MountState::Connecting | MountState::Unmounting)
            ) {
                return;
            }
            if let Some(h) = guard.active_hosts.remove(profile_id) {
                guard
                    .states
                    .insert(profile_id.to_string(), MountState::Unmounting);
                Some(h)
            } else {
                None
            }
        };

        let Some(handle) = handle_opt else {
            self.start_mount_async(profile_id);
            return;
        };

        self.post_ui_update();
        let id_owned = profile_id.to_string();
        let mgr = self.clone();
        std::thread::Builder::new()
            .name(format!("velomount-restart-{id_owned}"))
            .spawn(move || {
                handle.flush_and_unmount();
                drop(handle);
                {
                    let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                    guard.active_share_tags.remove(&id_owned);
                    guard.states.insert(id_owned.clone(), MountState::Stopped);
                }
                mgr.start_mount_async(&id_owned);
            })
            .ok();
    }

    /// Clears cached metadata, directory snapshots, negative lookups, and read chunks
    /// for an actively mounted profile without disturbing background staged uploads.
    pub fn refresh_profile_caches(&self, profile_id: &str) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let nh = guard.notify_hwnd;
        if let Some(handle) = guard.active_hosts.get(profile_id) {
            handle.refresh_caches();
            handle.trigger_volume_space_refresh_async(nh, false);
            true
        } else {
            false
        }
    }

    /// Refreshes metadata, read chunks, and cached peer locks on ALL mounted drives
    /// (called automatically after Windows system sleep/resume).
    pub fn refresh_all_mounted_caches(&self) -> usize {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let nh = guard.notify_hwnd;
        for handle in guard.active_hosts.values() {
            handle.refresh_caches();
            handle.trigger_volume_space_refresh_async(nh, false);
        }
        guard.active_hosts.len()
    }

    /// Non-blocking pure-RAM lookup of the latest cached volume space report for `profile_id`
    /// (safe to call inside Win32 `WM_PAINT` and mouse-hover tooltip resolution with 0 network I/O).
    pub fn profile_cached_volume_space(&self, profile_id: &str) -> Option<VolumeSpaceReport> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .active_hosts
            .get(profile_id)
            .and_then(|h| h.cached_volume_space_report().map(|(rep, _)| rep))
    }

    /// Triggers non-blocking background volume-space probes for any mounted drive whose cached
    /// report is missing or stale (`>= 30s`). Deduplicated atomically per drive.
    pub fn trigger_mounted_volume_space_refresh_if_stale(&self) {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let nh = guard.notify_hwnd;
        for handle in guard.active_hosts.values() {
            let need = match handle.cached_volume_space_report() {
                None => true,
                Some((_, age)) => age >= UI_SPACE_CACHE_TTL,
            };
            if need {
                handle.trigger_volume_space_refresh_async(nh, false);
            }
        }
    }

    /// Triggers a debounced (`>= 5s`) background volume-space refresh for `profile_id` right after
    /// an active write/upload finishes, invalidating the backend's space cache so the inline bar
    /// graph reflects updated free space promptly without spamming during rapid small writes.
    pub fn trigger_profile_volume_space_refresh_after_write(&self, profile_id: &str) {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let nh = guard.notify_hwnd;
        if let Some(handle) = guard.active_hosts.get(profile_id) {
            let need = match handle.cached_volume_space_report() {
                None => true,
                Some((_, age)) => age >= UI_SPACE_POST_WRITE_DEBOUNCE,
            };
            if need {
                handle.trigger_volume_space_refresh_async(nh, true);
            }
        }
    }

    /// Returns the number of background staged uploads currently queued/in-flight for `profile_id`.
    pub fn profile_pending_uploads(&self, profile_id: &str) -> usize {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .active_hosts
            .get(profile_id)
            .map_or(0, |h| h.pending_uploads())
    }

    /// Returns a lock-free transfer counter and active upload progress snapshot for `profile_id`.
    pub fn profile_transfer_snapshot(&self, profile_id: &str) -> Option<VfsTransferSnapshot> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .active_hosts
            .get(profile_id)
            .map(|h| h.transfer_snapshot())
    }

    /// Queries the live volume capacity breakdown for an actively mounted profile
    /// without holding `MountManager::inner` across remote backend RPCs.
    pub fn profile_volume_space_report(
        &self,
        profile_id: &str,
        force_refresh: bool,
    ) -> Result<VolumeSpaceReport, String> {
        let handle = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.active_hosts.get(profile_id).cloned()
        };
        match handle {
            Some(h) => h.volume_space_report(force_refresh),
            None => Err(String::from("drive is not mounted")),
        }
    }

    /// Returns total background staged uploads queued/in-flight across all mounted drives.
    pub fn total_pending_uploads(&self) -> usize {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .active_hosts
            .values()
            .map(|h| h.pending_uploads())
            .sum()
    }

    /// Returns a snapshot of active file locks (owned and observed from peers) for a mounted profile.
    pub fn profile_active_locks(&self, profile_id: &str) -> Vec<LockSnapshotEntry> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .active_hosts
            .get(profile_id)
            .map(|h| h.active_locks())
            .unwrap_or_default()
    }

    /// Releases/force-unlocks all active locks currently tracked on a mounted profile
    /// without holding `MountManager::inner` across remote unlock RPCs.
    pub fn force_unlock_profile_locks(&self, profile_id: &str) -> usize {
        let (handle, prof_name) = {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let h = guard.active_hosts.get(profile_id).cloned();
            let pname = guard
                .config
                .profiles
                .iter()
                .find(|p| p.id == profile_id)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| profile_id.to_string());
            (h, pname)
        };
        let unlocked = handle.map(|h| h.force_unlock_all()).unwrap_or(0);
        if unlocked > 0 {
            self.record_activity(
                ActivityLevel::Warning,
                prof_name,
                tf("alog.ev.locks_forced", &[("count", &unlocked.to_string())]),
            );
        }
        unlocked
    }

    /// Flushes and unmounts ALL active drives synchronously (called on Tray `Exit` or `Unmount All`).
    pub fn unmount_all_blocking(&self) {
        let handles: Vec<(String, Arc<dyn ActiveMountHandle>)> = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.shutting_down = true;
            guard.wait_generations.clear();
            for st in guard.states.values_mut() {
                if matches!(st, MountState::Waiting { .. }) {
                    *st = MountState::Stopped;
                }
            }
            guard.active_share_tags.clear();
            guard.active_hosts.drain().collect()
        };
        self.wait_cv.notify_all();
        for (id, h) in handles {
            h.flush_and_unmount();
            drop(h);
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.states.insert(id, MountState::Stopped);
        }
        let dc = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .disk_cache
            .take();
        if let Some(cache) = dc {
            cache.shutdown();
        }
        self.post_ui_update();
    }
}

/// Displays the localized per-volume storage capacity breakdown modal for an actively mounted
/// drive (shared between the System Tray menu and the Dashboard card context menu).
pub fn prompt_show_profile_volumes_modal(
    owner_hwnd: isize,
    manager: &MountManager,
    profile_id: &str,
    profile_name: &str,
    drive: &str,
) {
    let title_w = to_wide(&tf(
        "vol.modal_title",
        &[("name", profile_name), ("drive", drive)],
    ));
    let (body, icon_flag) = match manager.profile_volume_space_report(profile_id, false) {
        Ok(report) => (format_volume_space_modal_body(&report), MB_ICONINFORMATION),
        Err(err) => (
            tf("vol.query_failed", &[("error", err.as_str())]),
            MB_ICONWARNING,
        ),
    };
    let body_w = to_wide(&body);
    unsafe {
        MessageBoxW(
            owner_hwnd,
            body_w.as_ptr(),
            title_w.as_ptr(),
            MB_OK | icon_flag,
        );
    }
}

/// Displays the localized `Locked Files` inspection / force-unlock dialog for `profile_id`
/// (shared between the System Tray menu and the Dashboard context menu).
///
/// Returns `Some(unlocked_count)` if the user confirmed force-unlocking active locks.
pub fn prompt_manage_profile_locks_modal(
    owner_hwnd: isize,
    manager: &MountManager,
    profile_id: &str,
    profile_name: &str,
) -> Option<usize> {
    let locks = manager.profile_active_locks(profile_id);
    let title_w = to_wide(&tf("modal.locks_title", &[("name", profile_name)]));
    if locks.is_empty() {
        let body_w = to_wide(t("modal.locks_empty"));
        unsafe {
            MessageBoxW(
                owner_hwnd,
                body_w.as_ptr(),
                title_w.as_ptr(),
                MB_OK | MB_ICONINFORMATION,
            );
        }
        return None;
    }

    let mut lines = Vec::with_capacity(locks.len() + 2);
    for l in &locks {
        let line = if l.is_mine {
            tf("modal.locks_summary_mine", &[("path", &l.path)])
        } else {
            let safe_owner = sanitize_remote_lock_owner(&l.owner);
            tf(
                "modal.locks_summary_peer",
                &[("path", &l.path), ("owner", safe_owner.as_str())],
            )
        };
        lines.push(line);
    }
    lines.push(String::new());
    lines.push(String::from(t("modal.locks_confirm_unlock")));
    let body_w = to_wide(&lines.join("\n"));
    let ans = unsafe {
        MessageBoxW(
            owner_hwnd,
            body_w.as_ptr(),
            title_w.as_ptr(),
            MB_YESNO | MB_ICONINFORMATION,
        )
    };
    if ans == IDYES {
        let unlocked = manager.force_unlock_profile_locks(profile_id);
        manager.push_notice(
            t("notice.locks_unlocked_title"),
            tf(
                "notice.locks_unlocked_body",
                &[("name", profile_name), ("count", &unlocked.to_string())],
            ),
            NoticeLevel::Info,
        );
        Some(unlocked)
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn build_and_mount_profile(
    prof: &DriveProfile,
    upload_success_hook: Option<UploadSuccessHook>,
    upload_error_hook: Option<UploadErrorHook>,
    upload_conflict_hook: Option<UploadConflictHook>,
    crash_recovery_hook: Option<CrashRecoveryHook>,
    file_lock_notice_hook: Option<FileLockNoticeHook>,
    onedrive_refresh_hook: Option<RefreshTokenRotatedHook>,
    disk_cache: Option<Arc<DiskBlockCache>>,
    lock_owner_override: &str,
    share_tag_override: &str,
    apply_drive_icon: bool,
) -> Result<(String, Arc<dyn ActiveMountHandle>), ConnectFailure> {
    let chunk_bytes = prof.chunk_size_mib.clamp(1, 16) * 1024 * 1024;
    let max_cache_bytes = prof.max_cache_mib.max(prof.chunk_size_mib).clamp(16, 4096) * 1024 * 1024;
    let effective_disk_cache =
        disk_cache.filter(|dc| chunk_bytes <= dc.config().full_block_size);

    let is_sftp_low_spec =
        prof.backend_kind == ProfileBackendKind::Sftp && prof.sftp_low_spec_server;
    let effective_concurrent_reads = if is_sftp_low_spec {
        prof.max_concurrent_reads.clamp(1, 2)
    } else {
        prof.max_concurrent_reads.clamp(1, 32)
    };
    let dispatcher_threads =
        dispatcher_threads_for_mount(effective_concurrent_reads, is_sftp_low_spec);
    let effective_read_only = prof.read_only || prof.backend_kind == ProfileBackendKind::HttpDir;
    let lock_mode = if prof.file_lock_enabled && !effective_read_only {
        FileLockMode::Auto
    } else {
        FileLockMode::Off
    };
    let owner_label = if lock_owner_override.trim().is_empty() {
        velomount_core::default_lock_owner_label()
    } else {
        lock_owner_override.trim().to_string()
    };
    let clean_label = preferred_explorer_label(prof);
    let default_cc = ChunkCacheConfig::default();
    let vfs_cfg = VeloVfsConfig {
        volume_label: clean_label.clone(),
        read_only: effective_read_only,
        block_windows_system_dirs: prof.mount_mode == DriveMountMode::LocalDisk,
        max_concurrent_reads: effective_concurrent_reads,
        chunk_cache: ChunkCacheConfig {
            chunk_size: chunk_bytes,
            max_cache_bytes,
            read_ahead_chunks: if is_sftp_low_spec {
                1
            } else {
                default_cc.read_ahead_chunks
            },
            prefetch_workers: if is_sftp_low_spec {
                1
            } else {
                default_cc.prefetch_workers
            },
            disk_cache: effective_disk_cache,
            disk_cache_namespace: prof.id.clone(),
            ..default_cc
        },
        staging: StagingConfig {
            staging_dir: Some(profile_staging_dir(&prof.id)),
            on_upload_success: upload_success_hook,
            on_upload_error: upload_error_hook,
            on_upload_conflict: upload_conflict_hook,
            on_crash_recovery: crash_recovery_hook,
            ..StagingConfig::default()
        },
        file_lock: FileLockConfig {
            mode: lock_mode,
            owner_label,
            on_locked_by_other: file_lock_notice_hook,
            ..FileLockConfig::default()
        },
        ..VeloVfsConfig::default()
    };

    let mp_arg = if prof.drive_letter.trim().is_empty() || prof.drive_letter.trim() == "*" {
        None
    } else {
        Some(prof.drive_letter.trim())
    };

    let remote_root = if prof.remote_root.trim().is_empty() {
        "/"
    } else {
        prof.remote_root.trim()
    };
    let drive_icon_index = apply_drive_icon.then(|| icon_index_for_profile(prof));
    // `MountPoints2\_LabelFromReg` is only used for `WinFsp.Net` UNC drives; `WinFsp.Disk`
    // local disks natively display `VeloVfsConfig::volume_label` via `GetVolumeInfo`.
    let explorer_label = (apply_drive_icon && prof.mount_mode == DriveMountMode::Network)
        .then_some((share_tag_override, clean_label.as_str()));

    match prof.backend_kind {
        ProfileBackendKind::OneDrive => {
            let cfg = build_onedrive_config_for_profile(prof, remote_root, onedrive_refresh_hook)
                .map_err(ConnectFailure::plain)?;
            let backend = Arc::new(
                OneDriveBackend::connect(cfg)
                    .map_err(|e| ConnectFailure::from_backend("err.connect_auth_failed", "OneDrive", e))?,
            );
            let vfs = VeloVfs::new(backend, vfs_cfg).map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf("err.vfs_init_failed", &[("error", err.as_str())]))
            })?;
            mount_vfs_host(
                vfs,
                make_mount_options(prof, share_tag_override, "VeloOneDrive", prof.read_only, dispatcher_threads),
                mp_arg,
                drive_icon_index,
                explorer_label,
            )
            .map_err(ConnectFailure::plain)
        }
        ProfileBackendKind::Dropbox => {
            let cfg = build_dropbox_config_for_profile(prof, remote_root, onedrive_refresh_hook)
                .map_err(ConnectFailure::plain)?;
            let backend = Arc::new(
                DropboxBackend::connect(cfg)
                    .map_err(|e| ConnectFailure::from_backend("err.connect_auth_failed", "Dropbox", e))?,
            );
            let vfs = VeloVfs::new(backend, vfs_cfg).map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf("err.vfs_init_failed", &[("error", err.as_str())]))
            })?;
            mount_vfs_host(
                vfs,
                make_mount_options(prof, share_tag_override, "VeloDropbox", prof.read_only, dispatcher_threads),
                mp_arg,
                drive_icon_index,
                explorer_label,
            )
            .map_err(ConnectFailure::plain)
        }
        ProfileBackendKind::WebDav
        | ProfileBackendKind::S3
        | ProfileBackendKind::GoogleDrive => {
            let spec = build_cloud_config_for_profile(prof, remote_root)
                .map_err(ConnectFailure::plain)?;
            let backend = Arc::new(CloudBackend::connect(spec.config).map_err(|e| {
                ConnectFailure::from_backend("err.connect_auth_failed", spec.display_name, e)
            })?);
            let vfs = VeloVfs::new(backend, vfs_cfg).map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf("err.vfs_init_failed", &[("error", err.as_str())]))
            })?;
            mount_vfs_host(
                vfs,
                make_mount_options(prof, share_tag_override, spec.fs_name, prof.read_only, dispatcher_threads),
                mp_arg,
                drive_icon_index,
                explorer_label,
            )
            .map_err(ConnectFailure::plain)
        }
        ProfileBackendKind::LocalFolder => {
            let path_str = clean_user_path(&prof.local_backing_path);
            if path_str.is_empty() {
                return Err(ConnectFailure::plain(t("err.local_path_required")));
            }
            let strategy = if prof.local_staged_mode {
                WriteStrategy::StageAndUpload
            } else {
                WriteStrategy::DirectRandomWrite
            };
            let backend = Arc::new(LocalBackend::new(path_str, strategy).map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf("err.local_init_failed", &[("error", err.as_str())]))
            })?);
            let vfs = VeloVfs::new(backend, vfs_cfg).map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf("err.vfs_init_failed", &[("error", err.as_str())]))
            })?;
            mount_vfs_host(
                vfs,
                make_mount_options(prof, share_tag_override, "VeloFS", prof.read_only, dispatcher_threads),
                mp_arg,
                drive_icon_index,
                explorer_label,
            )
            .map_err(ConnectFailure::plain)
        }
        ProfileBackendKind::Ftp => {
            let (ftp_cfg, _default_share_tag) =
                build_ftp_config_for_profile(prof, remote_root).map_err(ConnectFailure::plain)?;
            let backend = Arc::new(FtpBackend::connect(ftp_cfg).map_err(|e| {
                ConnectFailure::from_backend("err.connect_auth_failed", "FTP/FTPS", e)
            })?);
            let vfs = VeloVfs::new(backend, vfs_cfg).map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf("err.vfs_init_failed", &[("error", err.as_str())]))
            })?;
            mount_vfs_host(
                vfs,
                make_mount_options(prof, share_tag_override, "VeloFTP", effective_read_only, dispatcher_threads),
                mp_arg,
                drive_icon_index,
                explorer_label,
            )
            .map_err(ConnectFailure::plain)
        }
        ProfileBackendKind::Smb => {
            let (smb_cfg, _default_share_tag) =
                build_smb_config_for_profile(prof, remote_root).map_err(ConnectFailure::plain)?;
            let backend = Arc::new(SmbBackend::connect(smb_cfg).map_err(|e| {
                ConnectFailure::from_backend("err.connect_auth_failed", "SMB", e)
            })?);
            let vfs = VeloVfs::new(backend, vfs_cfg).map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf("err.vfs_init_failed", &[("error", err.as_str())]))
            })?;
            mount_vfs_host(
                vfs,
                make_mount_options(prof, share_tag_override, "VeloSMB", effective_read_only, dispatcher_threads),
                mp_arg,
                drive_icon_index,
                explorer_label,
            )
            .map_err(ConnectFailure::plain)
        }
        ProfileBackendKind::Nfs => {
            let (nfs_cfg, _default_share_tag) =
                build_nfs_config_for_profile(prof, remote_root).map_err(ConnectFailure::plain)?;
            let backend = Arc::new(NfsBackend::connect(nfs_cfg).map_err(|e| {
                ConnectFailure::from_backend("err.nfs_connect_failed", "NFS", e)
            })?);
            let vfs = VeloVfs::new(backend, vfs_cfg).map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf("err.vfs_init_failed", &[("error", err.as_str())]))
            })?;
            mount_vfs_host(
                vfs,
                make_mount_options(prof, share_tag_override, "VeloNFS", effective_read_only, dispatcher_threads),
                mp_arg,
                drive_icon_index,
                explorer_label,
            )
            .map_err(ConnectFailure::plain)
        }
        ProfileBackendKind::HttpDir => {
            let (http_cfg, _default_share_tag) =
                build_http_dir_config_for_profile(prof, remote_root)
                    .map_err(ConnectFailure::plain)?;
            let backend = Arc::new(HttpDirBackend::connect(http_cfg).map_err(|e| {
                ConnectFailure::from_backend("err.http_connect_failed", "HTTP", e)
            })?);
            let vfs = VeloVfs::new(backend, vfs_cfg).map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf("err.vfs_init_failed", &[("error", err.as_str())]))
            })?;
            mount_vfs_host(
                vfs,
                make_mount_options(prof, share_tag_override, "VeloHTTP", true, dispatcher_threads),
                mp_arg,
                drive_icon_index,
                explorer_label,
            )
            .map_err(ConnectFailure::plain)
        }
        ProfileBackendKind::Sftp => {
            let (sftp_cfg, _default_share_tag) =
                build_sftp_config_for_profile(prof, remote_root).map_err(ConnectFailure::plain)?;
            let backend = Arc::new(SftpBackend::connect(sftp_cfg).map_err(|e| {
                ConnectFailure::from_backend("err.connect_auth_failed", "SFTP", e)
            })?);
            let vfs = VeloVfs::new(backend, vfs_cfg).map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf("err.vfs_init_failed", &[("error", err.as_str())]))
            })?;
            mount_vfs_host(
                vfs,
                make_mount_options(prof, share_tag_override, "VeloSFTP", prof.read_only, dispatcher_threads),
                mp_arg,
                drive_icon_index,
                explorer_label,
            )
            .map_err(ConnectFailure::plain)
        }
    }
}

struct PreparedCloudProfile {
    config: CloudConfig,
    display_name: &'static str,
    fs_name: &'static str,
    target_desc: String,
}

fn resolve_profile_tls_policy(prof: &DriveProfile) -> Result<TlsCertPolicy, String> {
    match prof.tls_trust_mode {
        TlsTrustKind::SystemRoots => Ok(TlsCertPolicy::SystemRoots),
        TlsTrustKind::TrustOnFirstUse => Ok(TlsCertPolicy::InteractiveTofu {
            path: default_known_tls_certs_path(),
        }),
        TlsTrustKind::PinSha256 => {
            let pin = prof.tls_pin_sha256.trim();
            if pin.is_empty() {
                return Err(String::from(t("err.tls_pin_required")));
            }
            Ok(TlsCertPolicy::PinSha256(pin.to_string()))
        }
    }
}

fn build_ftp_config_for_profile(
    prof: &DriveProfile,
    remote_root: &str,
) -> Result<(FtpConfig, String), String> {
    let host = prof.ftp_host.trim();
    if host.is_empty() {
        return Err(String::from(t("err.ftp_host_required")));
    }
    let user = if prof.ftp_user.trim().is_empty() {
        "anonymous"
    } else {
        prof.ftp_user.trim()
    };
    let pw = prof
        .decrypt_secret()?
        .unwrap_or_else(|| velomount_core::SecretString::new("anonymous@"));
    let sec = match prof.ftp_security {
        FtpSecurityKind::ExplicitTls => FtpSecurityMode::ExplicitTls,
        FtpSecurityKind::ImplicitTls => FtpSecurityMode::ImplicitTls,
        FtpSecurityKind::Plain => FtpSecurityMode::Plain,
    };
    let tls_policy = if sec == FtpSecurityMode::Plain {
        TlsCertPolicy::SystemRoots
    } else {
        resolve_profile_tls_policy(prof)?
    };
    let enc = if prof.ftp_force_cp949 {
        FtpEncoding::ForceCp949
    } else {
        FtpEncoding::AutoUtf8OrCp949
    };
    let port = if prof.ftp_port == 0 {
        if sec == FtpSecurityMode::ImplicitTls {
            990
        } else {
            21
        }
    } else {
        prof.ftp_port
    };
    let cfg = FtpConfig::new(host, port, user, pw)
        .with_remote_root(remote_root)
        .with_security(sec, tls_policy)
        .with_encoding(enc);
    Ok((cfg, sanitize_share_tag(host)))
}

fn build_smb_config_for_profile(
    prof: &DriveProfile,
    remote_root: &str,
) -> Result<(SmbConfig, String), String> {
    let host = prof.smb_host.trim();
    let share = prof
        .smb_share
        .trim()
        .trim_matches(|c| c == '/' || c == '\\');
    if host.is_empty() || share.is_empty() {
        return Err(String::from(t("err.smb_host_share_required")));
    }
    let user = prof.smb_user.trim();
    if user.is_empty() {
        return Err(String::from(t("err.smb_user_required")));
    }
    let pw = prof
        .decrypt_secret()?
        .unwrap_or_else(|| velomount_core::SecretString::new(""));
    let port = if prof.smb_port == 0 { 445 } else { prof.smb_port };
    let cfg = SmbConfig::new(host, port, share, user, pw)
        .with_remote_root(remote_root)
        .with_domain(prof.smb_domain.trim());
    Ok((cfg, sanitize_share_tag(share)))
}

fn build_nfs_config_for_profile(
    prof: &DriveProfile,
    remote_root: &str,
) -> Result<(NfsConfig, String), String> {
    let host = prof.nfs_host.trim();
    if host.is_empty() {
        return Err(String::from(t("err.nfs_host_required")));
    }
    if remote_root.trim().is_empty() || remote_root.trim() == "/" {
        return Err(String::from(t("err.nfs_export_required")));
    }
    let nfs_port = if prof.nfs_port == 0 { 2049 } else { prof.nfs_port };
    let mport = if prof.nfs_mount_port == 0 {
        None
    } else {
        Some(prof.nfs_mount_port)
    };
    let cfg = NfsConfig::new(host, remote_root)
        .with_ports(nfs_port, mport)
        .with_uid_gid(prof.nfs_uid, prof.nfs_gid);
    Ok((cfg, sanitize_share_tag(host)))
}

fn build_http_dir_config_for_profile(
    prof: &DriveProfile,
    remote_root: &str,
) -> Result<(HttpDirConfig, String), String> {
    let ep = prof.http_endpoint.trim();
    if ep.is_empty() {
        return Err(String::from(t("err.http_url_required")));
    }
    let tls_policy = resolve_profile_tls_policy(prof)?;
    let auth = if prof.http_user.trim().is_empty() {
        HttpDirAuth::None
    } else {
        HttpDirAuth::UsernamePassword {
            username: prof.http_user.trim().to_string(),
            password: prof
                .decrypt_secret()?
                .unwrap_or_else(|| velomount_core::SecretString::new("")),
        }
    };
    let cfg = HttpDirConfig::new(ep)
        .with_remote_root(remote_root)
        .with_auth(auth)
        .with_tls_policy(tls_policy);
    Ok((cfg, sanitize_share_tag(&prof.name)))
}

fn build_cloud_config_for_profile(
    prof: &DriveProfile,
    remote_root: &str,
) -> Result<PreparedCloudProfile, String> {
    let tls_policy = resolve_profile_tls_policy(prof)?;
    match prof.backend_kind {
        ProfileBackendKind::WebDav => {
            let endpoint = prof.webdav_endpoint.trim();
            if endpoint.is_empty() {
                return Err(String::from(t("err.webdav_url_required")));
            }
            let user_opt = {
                let u = prof.webdav_user.trim();
                if u.is_empty() { None } else { Some(u.to_string()) }
            };
            let pass_opt = prof.decrypt_secret()?;
            let config = CloudConfig::new(CloudProvider::WebDav {
                endpoint: endpoint.to_string(),
                username: user_opt,
                password: pass_opt,
                token: None,
                disable_depth_infinity: prof.webdav_disable_depth_infinity,
            })
            .with_root(remote_root)
            .with_tls_policy(tls_policy);
            Ok(PreparedCloudProfile {
                config,
                display_name: "WebDAV",
                fs_name: "VeloDAV",
                target_desc: endpoint.to_string(),
            })
        }
        ProfileBackendKind::S3 => {
            let bucket = prof.s3_bucket.trim();
            if bucket.is_empty() {
                return Err(String::from(t("err.s3_bucket_required")));
            }
            let endpoint_opt = {
                let ep = prof.s3_endpoint.trim();
                if ep.is_empty() { None } else { Some(ep.to_string()) }
            };
            let region = if prof.s3_region.trim().is_empty() {
                String::from("us-east-1")
            } else {
                prof.s3_region.trim().to_string()
            };
            let ak_opt = {
                let ak = prof.s3_access_key_id.trim();
                if ak.is_empty() { None } else { Some(ak.to_string()) }
            };
            let sk_opt = prof.decrypt_secret()?;
            let target_desc = match &endpoint_opt {
                Some(ep) => format!("s3://{bucket} ({ep}, {region})"),
                None => format!("s3://{bucket} (AWS {region})"),
            };
            let config = CloudConfig::new(CloudProvider::S3 {
                endpoint: endpoint_opt,
                bucket: bucket.to_string(),
                region,
                access_key_id: ak_opt,
                secret_access_key: sk_opt,
                virtual_host_style: prof.s3_virtual_host_style,
            })
            .with_root(remote_root)
            .with_tls_policy(tls_policy);
            Ok(PreparedCloudProfile {
                config,
                display_name: "S3",
                fs_name: "VeloS3",
                target_desc,
            })
        }
        ProfileBackendKind::GoogleDrive => {
            let access_token = prof.decrypt_secret()?;
            let refresh_token = prof.decrypt_oauth_refresh_token()?;
            let client_secret = prof.decrypt_oauth_client_secret()?;
            let client_id = {
                let cid = prof.cloud_client_id.trim();
                if cid.is_empty() { None } else { Some(cid.to_string()) }
            };
            let drive_id = {
                let did = prof.cloud_drive_id.trim();
                if did.is_empty() { None } else { Some(did.to_string()) }
            };

            if access_token.is_none() && refresh_token.is_none() {
                return Err(String::from(t("err.gdrive_token_required")));
            }
            if refresh_token.is_some() && (client_id.is_none() || client_secret.is_none()) {
                return Err(String::from(t("err.gdrive_client_required")));
            }
            let target_desc = match &drive_id {
                Some(did) => tf("conn.gdrive_shared", &[("id", did.as_str())]),
                None => String::from(t("conn.gdrive_my_drive")),
            };
            let config = CloudConfig::new(CloudProvider::GoogleDrive {
                access_token,
                refresh_token,
                client_id,
                client_secret,
                drive_id,
            })
            .with_root(remote_root);
            Ok(PreparedCloudProfile {
                config,
                display_name: "Google Drive",
                fs_name: "VeloGDrive",
                target_desc,
            })
        }
        ProfileBackendKind::OneDrive
        | ProfileBackendKind::Dropbox
        | ProfileBackendKind::Sftp
        | ProfileBackendKind::Ftp
        | ProfileBackendKind::Smb
        | ProfileBackendKind::Nfs
        | ProfileBackendKind::HttpDir
        | ProfileBackendKind::LocalFolder => {
            Err(String::from("internal: unexpected non-cloud backend kind"))
        }
    }
}

fn build_onedrive_config_for_profile(
    prof: &DriveProfile,
    remote_root: &str,
    rotation_hook: Option<RefreshTokenRotatedHook>,
) -> Result<OneDriveConfig, String> {
    let access_token = prof.decrypt_secret()?;
    let refresh_token = prof.decrypt_oauth_refresh_token()?;
    let client_secret = prof.decrypt_oauth_client_secret()?;
    let client_id = {
        let cid = prof.cloud_client_id.trim();
        if cid.is_empty() {
            None
        } else {
            Some(cid.to_string())
        }
    };

    if access_token.is_none() && refresh_token.is_none() {
        return Err(String::from(t("err.onedrive_token_required")));
    }
    if refresh_token.is_some() && client_id.is_none() {
        return Err(String::from(t("err.onedrive_client_required")));
    }

    let mut cfg = OneDriveConfig::new(access_token, refresh_token, client_id, client_secret)
        .with_root(remote_root);
    if let Some(hook) = rotation_hook {
        cfg = cfg.with_refresh_token_rotated_hook(hook);
    }
    Ok(cfg)
}

fn build_dropbox_config_for_profile(
    prof: &DriveProfile,
    remote_root: &str,
    rotation_hook: Option<RefreshTokenRotatedHook>,
) -> Result<DropboxConfig, String> {
    let access_token = prof.decrypt_secret()?;
    let refresh_token = prof.decrypt_oauth_refresh_token()?;
    let client_secret = prof.decrypt_oauth_client_secret()?;
    let client_id = {
        let cid = prof.cloud_client_id.trim();
        if cid.is_empty() {
            None
        } else {
            Some(cid.to_string())
        }
    };

    if access_token.is_none() && refresh_token.is_none() {
        return Err(String::from(t("err.dropbox_token_required")));
    }
    if refresh_token.is_some() && client_id.is_none() {
        return Err(String::from(t("err.dropbox_client_required")));
    }

    let mut cfg = DropboxConfig::new(access_token, refresh_token, client_id, client_secret)
        .with_root(remote_root);
    if let Some(hook) = rotation_hook {
        cfg = cfg.with_refresh_token_rotated_hook(hook);
    }
    Ok(cfg)
}

fn build_sftp_config_for_profile(
    prof: &DriveProfile,
    remote_root: &str,
) -> Result<(SftpConfig, String), String> {
    let host_str = prof.sftp_host.trim();
    let user_str = prof.sftp_user.trim();
    if host_str.is_empty() || user_str.is_empty() {
        return Err(String::from(t("err.sftp_host_user_required")));
    }

    let secret_opt = prof.decrypt_secret()?;
    let inline_key_opt = prof.decrypt_inline_key()?;

    // Defensive auto-recovery if user accidentally picked an SSH private key file in the `known_hosts` box!
    let raw_hk_val = clean_user_path(&prof.host_key_value);
    let misplaced_key_in_hk = prof.host_key_mode != HostKeyMode::PinSha256
        && !raw_hk_val.is_empty()
        && file_looks_like_private_key(std::path::Path::new(raw_hk_val));

    let mut effective_key_path = clean_user_path(&prof.sftp_key_path).to_string();
    if effective_key_path.is_empty() && misplaced_key_in_hk {
        effective_key_path = raw_hk_val.to_string();
    }

    let auth = match prof.sftp_auth_kind {
        SftpAuthKind::Password => {
            let pw = secret_opt.ok_or_else(|| String::from(t("err.sftp_password_required")))?;
            if pw.expose().trim_start().starts_with("-----BEGIN ") {
                SftpAuth::PrivateKeyPem {
                    pem: pw,
                    passphrase: None,
                }
            } else {
                SftpAuth::Password(pw)
            }
        }
        SftpAuthKind::InlinePrivateKey => {
            if let Some(pem) = inline_key_opt {
                SftpAuth::PrivateKeyPem {
                    pem,
                    passphrase: secret_opt,
                }
            } else if let Some(sec) = secret_opt {
                if sec.expose().trim_start().starts_with("-----BEGIN ") {
                    SftpAuth::PrivateKeyPem {
                        pem: sec,
                        passphrase: None,
                    }
                } else {
                    return Err(String::from(t("err.sftp_inline_key_required")));
                }
            } else {
                return Err(String::from(t("err.sftp_inline_key_required")));
            }
        }
        SftpAuthKind::PrivateKeyFile => {
            if !effective_key_path.is_empty() {
                if effective_key_path.starts_with("-----BEGIN ") {
                    return Err(String::from(t("err.sftp_key_in_path_field")));
                }
                SftpAuth::PrivateKeyFile {
                    key_path: PathBuf::from(&effective_key_path),
                    passphrase: secret_opt,
                }
            } else if let Some(pem) = inline_key_opt {
                SftpAuth::PrivateKeyPem {
                    pem,
                    passphrase: secret_opt,
                }
            } else if let Some(sec) = secret_opt {
                // Smart fallback: user left key file empty and entered their password (or PEM key) into secret!
                if sec.expose().trim_start().starts_with("-----BEGIN ") {
                    SftpAuth::PrivateKeyPem {
                        pem: sec,
                        passphrase: None,
                    }
                } else {
                    SftpAuth::Password(sec)
                }
            } else {
                return Err(String::from(t("err.sftp_key_or_pw_required")));
            }
        }
    };

    let safe_hk_path = if misplaced_key_in_hk || raw_hk_val.is_empty() {
        default_known_hosts_path()
    } else {
        PathBuf::from(raw_hk_val)
    };

    let hk_policy = match prof.host_key_mode {
        HostKeyMode::PinSha256 => {
            let pin = prof.host_key_value.trim();
            if pin.is_empty() {
                return Err(String::from(t("err.sftp_pin_required")));
            }
            HostKeyPolicy::PinSha256(pin.to_string())
        }
        HostKeyMode::StrictKnownHosts => HostKeyPolicy::StrictKnownHosts { path: safe_hk_path },
        HostKeyMode::TrustOnFirstUse => HostKeyPolicy::TrustOnFirstUse { path: safe_hk_path },
    };

    let sftp_cfg = SftpConfig::new(host_str, prof.sftp_port.max(1), user_str, auth, hk_policy)
        .with_remote_root(remote_root)
        .with_low_spec_server(prof.sftp_low_spec_server);
    Ok((sftp_cfg, sanitize_share_tag(host_str)))
}

/// Validates credentials, handshake, and root directory reachability (`stat("/")` + `space_info()`)
/// for `prof` without mounting a drive letter (works even when WinFsp is not installed yet).
pub fn test_profile_connection(prof: &DriveProfile) -> Result<ConnectionTestReport, String> {
    test_profile_connection_detailed(prof).map_err(|f| f.message)
}

/// Detailed variant of [`test_profile_connection`] preserving structured TLS rejection metadata
/// so the Settings UI can present an interactive YES/NO fingerprint confirmation prompt.
pub fn test_profile_connection_detailed(
    prof: &DriveProfile,
) -> Result<ConnectionTestReport, ConnectFailure> {
    let started = std::time::Instant::now();
    let remote_root = if prof.remote_root.trim().is_empty() {
        "/"
    } else {
        prof.remote_root.trim()
    };

    match prof.backend_kind {
        ProfileBackendKind::Sftp => {
            let (sftp_cfg, _) =
                build_sftp_config_for_profile(prof, remote_root).map_err(ConnectFailure::plain)?;
            // Skip background Data TCP pre-warm since we drop the test session immediately.
            let backend = SftpBackend::connect(sftp_cfg.with_prewarm_data_session(false))
                .map_err(|e| ConnectFailure::from_backend("err.connect_auth_failed", "SFTP", e))?;
            let root_md = backend.stat("/").map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf(
                    "err.remote_root_stat_failed",
                    &[("root", remote_root), ("error", err.as_str())],
                ))
            })?;
            if !root_md.is_dir() {
                return Err(ConnectFailure::plain(tf(
                    "err.remote_root_not_dir",
                    &[("root", remote_root)],
                )));
            }
            let space_detail = backend
                .volume_space_report()
                .ok()
                .map(|r| format_volume_space_for_conn_dialog(&r))
                .unwrap_or_default();
            let cipher = backend
                .negotiated_cipher()
                .unwrap_or_else(|| String::from(t("common.unknown")));
            let ms = started.elapsed().as_millis().to_string();
            let port_str = prof.sftp_port.max(1).to_string();
            drop(backend);

            Ok(ConnectionTestReport {
                status_bar_summary: tf(
                    "conn.sftp_summary",
                    &[("cipher", cipher.as_str()), ("ms", ms.as_str())],
                ),
                dialog_body: format!(
                    "{}{}",
                    tf(
                        "conn.sftp_dialog",
                        &[
                            ("cipher", cipher.as_str()),
                            ("host", prof.sftp_host.trim()),
                            ("port", port_str.as_str()),
                            ("root", remote_root),
                            ("ms", ms.as_str()),
                        ],
                    ),
                    space_detail
                ),
            })
        }
        ProfileBackendKind::OneDrive => {
            let cfg = build_onedrive_config_for_profile(prof, remote_root, None)
                .map_err(ConnectFailure::plain)?;
            let backend = OneDriveBackend::connect(cfg)
                .map_err(|e| ConnectFailure::from_backend("err.connect_auth_failed", "OneDrive", e))?;
            let root_md = backend.stat("/").map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf(
                    "err.remote_root_stat_failed",
                    &[("root", remote_root), ("error", err.as_str())],
                ))
            })?;
            if !root_md.is_dir() {
                return Err(ConnectFailure::plain(tf(
                    "err.remote_root_not_dir",
                    &[("root", remote_root)],
                )));
            }
            let space_detail = backend
                .volume_space_report()
                .ok()
                .map(|r| format_volume_space_for_conn_dialog(&r))
                .unwrap_or_default();
            let ms = started.elapsed().as_millis().to_string();
            drop(backend);

            Ok(ConnectionTestReport {
                status_bar_summary: tf(
                    "conn.cloud_summary",
                    &[("proto", "OneDrive"), ("ms", ms.as_str()), ("tls", "")],
                ),
                dialog_body: format!(
                    "{}{}",
                    tf(
                        "conn.cloud_dialog",
                        &[
                            ("proto", "OneDrive"),
                            ("target", "Microsoft OneDrive (Graph API)"),
                            ("root", remote_root),
                            ("ms", ms.as_str()),
                        ],
                    ),
                    space_detail
                ),
            })
        }
        ProfileBackendKind::Dropbox => {
            let cfg = build_dropbox_config_for_profile(prof, remote_root, None)
                .map_err(ConnectFailure::plain)?;
            let backend = DropboxBackend::connect(cfg)
                .map_err(|e| ConnectFailure::from_backend("err.connect_auth_failed", "Dropbox", e))?;
            let root_md = backend.stat("/").map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf(
                    "err.remote_root_stat_failed",
                    &[("root", remote_root), ("error", err.as_str())],
                ))
            })?;
            if !root_md.is_dir() {
                return Err(ConnectFailure::plain(tf(
                    "err.remote_root_not_dir",
                    &[("root", remote_root)],
                )));
            }
            let space_detail = backend
                .volume_space_report()
                .ok()
                .map(|r| format_volume_space_for_conn_dialog(&r))
                .unwrap_or_default();
            let ms = started.elapsed().as_millis().to_string();
            drop(backend);

            Ok(ConnectionTestReport {
                status_bar_summary: tf(
                    "conn.cloud_summary",
                    &[("proto", "Dropbox"), ("ms", ms.as_str()), ("tls", "")],
                ),
                dialog_body: format!(
                    "{}{}",
                    tf(
                        "conn.cloud_dialog",
                        &[
                            ("proto", "Dropbox"),
                            ("target", "Dropbox (API v2)"),
                            ("root", remote_root),
                            ("ms", ms.as_str()),
                        ],
                    ),
                    space_detail
                ),
            })
        }
        ProfileBackendKind::WebDav
        | ProfileBackendKind::S3
        | ProfileBackendKind::GoogleDrive => {
            let spec = build_cloud_config_for_profile(prof, remote_root)
                .map_err(ConnectFailure::plain)?;
            let backend = CloudBackend::connect(spec.config).map_err(|e| {
                ConnectFailure::from_backend("err.connect_auth_failed", spec.display_name, e)
            })?;
            let root_md = backend.stat("/").map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf(
                    "err.remote_root_stat_failed",
                    &[("root", remote_root), ("error", err.as_str())],
                ))
            })?;
            if !root_md.is_dir() {
                return Err(ConnectFailure::plain(tf(
                    "err.remote_root_not_dir",
                    &[("root", remote_root)],
                )));
            }
            let space_detail = backend
                .volume_space_report()
                .ok()
                .map(|r| format_volume_space_for_conn_dialog(&r))
                .unwrap_or_default();
            let tls_fp = backend
                .peer_tls_sha256()
                .map(|fp| format!(", TLS: {fp}"))
                .unwrap_or_default();
            let ms = started.elapsed().as_millis().to_string();
            drop(backend);

            Ok(ConnectionTestReport {
                status_bar_summary: tf(
                    "conn.cloud_summary",
                    &[
                        ("proto", spec.display_name),
                        ("ms", ms.as_str()),
                        ("tls", tls_fp.as_str()),
                    ],
                ),
                dialog_body: format!(
                    "{}{}",
                    tf(
                        "conn.cloud_dialog",
                        &[
                            ("proto", spec.display_name),
                            ("target", spec.target_desc.as_str()),
                            ("root", remote_root),
                            ("ms", ms.as_str()),
                        ],
                    ),
                    space_detail
                ),
            })
        }
        ProfileBackendKind::Ftp => {
            let (ftp_cfg, _) =
                build_ftp_config_for_profile(prof, remote_root).map_err(ConnectFailure::plain)?;
            let sec_label = match prof.ftp_security {
                FtpSecurityKind::ExplicitTls => "FTPES (Explicit TLS)",
                FtpSecurityKind::ImplicitTls => "FTPS (Implicit TLS)",
                FtpSecurityKind::Plain => t("conn.ftp_plain"),
            };
            let backend = FtpBackend::connect(ftp_cfg).map_err(|e| {
                ConnectFailure::from_backend("err.connect_auth_failed", "FTP/FTPS", e)
            })?;
            let root_md = backend.stat("/").map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf(
                    "err.remote_root_stat_failed",
                    &[("root", remote_root), ("error", err.as_str())],
                ))
            })?;
            if !root_md.is_dir() {
                return Err(ConnectFailure::plain(tf(
                    "err.remote_root_not_dir",
                    &[("root", remote_root)],
                )));
            }
            let tls_fp = backend
                .peer_tls_sha256()
                .map(|fp| format!(", TLS: {fp}"))
                .unwrap_or_default();
            let ms = started.elapsed().as_millis().to_string();
            let port_str = prof.ftp_port.max(1).to_string();
            drop(backend);
            Ok(ConnectionTestReport {
                status_bar_summary: tf(
                    "conn.ftp_summary",
                    &[
                        ("sec", sec_label),
                        ("ms", ms.as_str()),
                        ("tls", tls_fp.as_str()),
                    ],
                ),
                dialog_body: tf(
                    "conn.ftp_dialog",
                    &[
                        ("sec", sec_label),
                        ("host", prof.ftp_host.trim()),
                        ("port", port_str.as_str()),
                        ("root", remote_root),
                        ("ms", ms.as_str()),
                    ],
                ),
            })
        }
        ProfileBackendKind::Smb => {
            let (smb_cfg, _) =
                build_smb_config_for_profile(prof, remote_root).map_err(ConnectFailure::plain)?;
            let backend = SmbBackend::connect(smb_cfg)
                .map_err(|e| ConnectFailure::from_backend("err.connect_auth_failed", "SMB", e))?;
            let dialect = match backend.negotiated_dialect() {
                0x0202 => "SMB 2.0.2",
                0x0210 => "SMB 2.1",
                0x0300 => "SMB 3.0",
                0x0302 => "SMB 3.0.2",
                0x0311 => "SMB 3.1.1",
                other => {
                    let _ = other;
                    "SMB2/3"
                }
            };
            let space_detail = backend
                .volume_space_report()
                .ok()
                .map(|r| format_volume_space_for_conn_dialog(&r))
                .unwrap_or_default();
            let ms = started.elapsed().as_millis().to_string();
            let port_str = prof.smb_port.max(1).to_string();
            drop(backend);
            Ok(ConnectionTestReport {
                status_bar_summary: tf(
                    "conn.smb_summary",
                    &[("dialect", dialect), ("ms", ms.as_str())],
                ),
                dialog_body: format!(
                    "{}{}",
                    tf(
                        "conn.smb_dialog",
                        &[
                            ("dialect", dialect),
                            ("host", prof.smb_host.trim()),
                            ("port", port_str.as_str()),
                            ("share", prof.smb_share.trim()),
                            ("root", remote_root),
                            ("ms", ms.as_str()),
                        ],
                    ),
                    space_detail
                ),
            })
        }
        ProfileBackendKind::Nfs => {
            let (nfs_cfg, _) =
                build_nfs_config_for_profile(prof, remote_root).map_err(ConnectFailure::plain)?;
            let backend = NfsBackend::connect(nfs_cfg).map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf("err.nfs_connect_failed", &[("error", err.as_str())]))
            })?;
            let space_detail = backend
                .volume_space_report()
                .ok()
                .map(|r| format_volume_space_for_conn_dialog(&r))
                .unwrap_or_default();
            let ms = started.elapsed().as_millis().to_string();
            let port_str = prof.nfs_port.max(1).to_string();
            let uid_str = prof.nfs_uid.to_string();
            let gid_str = prof.nfs_gid.to_string();
            drop(backend);
            Ok(ConnectionTestReport {
                status_bar_summary: tf(
                    "conn.nfs_summary",
                    &[("root", remote_root), ("ms", ms.as_str())],
                ),
                dialog_body: format!(
                    "{}{}",
                    tf(
                        "conn.nfs_dialog",
                        &[
                            ("host", prof.nfs_host.trim()),
                            ("port", port_str.as_str()),
                            ("root", remote_root),
                            ("uid", uid_str.as_str()),
                            ("gid", gid_str.as_str()),
                            ("ms", ms.as_str()),
                        ],
                    ),
                    space_detail
                ),
            })
        }
        ProfileBackendKind::HttpDir => {
            let (http_cfg, _) = build_http_dir_config_for_profile(prof, remote_root)
                .map_err(ConnectFailure::plain)?;
            let backend = HttpDirBackend::connect(http_cfg).map_err(|e| {
                ConnectFailure::from_backend("err.http_connect_failed", "HTTP", e)
            })?;
            let entries = backend.list_dir("/").map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf("err.http_list_failed", &[("error", err.as_str())]))
            })?;
            let tls_fp = backend
                .peer_tls_sha256()
                .map(|fp| format!(", TLS: {fp}"))
                .unwrap_or_default();
            let ms = started.elapsed().as_millis().to_string();
            let count_str = entries.len().to_string();
            drop(backend);
            Ok(ConnectionTestReport {
                status_bar_summary: tf(
                    "conn.http_summary",
                    &[
                        ("count", count_str.as_str()),
                        ("ms", ms.as_str()),
                        ("tls", tls_fp.as_str()),
                    ],
                ),
                dialog_body: tf(
                    "conn.http_dialog",
                    &[
                        ("count", count_str.as_str()),
                        ("url", prof.http_endpoint.trim()),
                        ("ms", ms.as_str()),
                    ],
                ),
            })
        }
        ProfileBackendKind::LocalFolder => {
            let path_str = clean_user_path(&prof.local_backing_path);
            if path_str.is_empty() {
                return Err(ConnectFailure::plain(t("err.local_path_required")));
            }
            let p = std::path::Path::new(path_str);
            if !p.exists() {
                return Err(ConnectFailure::plain(tf(
                    "err.local_not_found",
                    &[("path", path_str)],
                )));
            }
            if !p.is_dir() {
                return Err(ConnectFailure::plain(tf(
                    "err.local_not_dir",
                    &[("path", path_str)],
                )));
            }
            let strategy = if prof.local_staged_mode {
                WriteStrategy::StageAndUpload
            } else {
                WriteStrategy::DirectRandomWrite
            };
            let backend = LocalBackend::new(path_str, strategy).map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf("err.local_access_failed", &[("error", err.as_str())]))
            })?;
            let root_md = backend.stat("/").map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf("err.local_stat_failed", &[("error", err.as_str())]))
            })?;
            if !root_md.is_dir() {
                return Err(ConnectFailure::plain(tf(
                    "err.local_not_dir",
                    &[("path", path_str)],
                )));
            }
            let _ = backend.space_info();
            let ms = started.elapsed().as_millis().to_string();

            Ok(ConnectionTestReport {
                status_bar_summary: tf("conn.local_summary", &[("ms", ms.as_str())]),
                dialog_body: tf(
                    "conn.local_dialog",
                    &[("path", path_str), ("ms", ms.as_str())],
                ),
            })
        }
    }
}

fn preferred_share_tag_for_profile(prof: &DriveProfile) -> String {
    let raw = match prof.backend_kind {
        ProfileBackendKind::Sftp => prof.sftp_host.trim(),
        ProfileBackendKind::Ftp => prof.ftp_host.trim(),
        ProfileBackendKind::Nfs => prof.nfs_host.trim(),
        ProfileBackendKind::Smb => prof
            .smb_share
            .trim()
            .trim_matches(|c| c == '/' || c == '\\'),
        ProfileBackendKind::S3 => prof.s3_bucket.trim(),
        ProfileBackendKind::WebDav
        | ProfileBackendKind::GoogleDrive
        | ProfileBackendKind::OneDrive
        | ProfileBackendKind::Dropbox
        | ProfileBackendKind::HttpDir
        | ProfileBackendKind::LocalFolder => prof.name.trim(),
    };
    sanitize_share_tag(if raw.is_empty() { &prof.name } else { raw })
}

fn allocate_unique_share_tag(
    base_tag: &str,
    reserved: &HashMap<String, String>,
    self_profile_id: &str,
) -> String {
    let clean_base = sanitize_share_tag(base_tag);
    let is_taken = |candidate: &str| -> bool {
        reserved
            .iter()
            .any(|(pid, existing)| pid != self_profile_id && existing.eq_ignore_ascii_case(candidate))
    };
    if !is_taken(&clean_base) {
        return clean_base;
    }
    for n in 2u32..10_000 {
        let suffix = format!("_{n}");
        let max_prefix = 32usize.saturating_sub(suffix.len());
        let prefix: String = clean_base.chars().take(max_prefix).collect();
        let candidate = format!("{prefix}{suffix}");
        if !is_taken(&candidate) {
            return candidate;
        }
    }
    format!("mount_{}", sanitize_share_tag(self_profile_id))
}

fn sanitize_share_tag(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    if cleaned.trim_matches('_').is_empty() {
        String::from("remote")
    } else {
        cleaned
    }
}

pub(crate) fn reorder_profiles_vec(
    profiles: &mut Vec<DriveProfile>,
    from_idx: usize,
    to_idx: usize,
) -> bool {
    let len = profiles.len();
    if from_idx >= len || to_idx >= len || from_idx == to_idx {
        return false;
    }
    let item = profiles.remove(from_idx);
    profiles.insert(to_idx, item);
    true
}

pub(crate) fn move_profile_in_vec(
    profiles: &mut Vec<DriveProfile>,
    profile_id: &str,
    delta: isize,
) -> Option<usize> {
    let len = profiles.len();
    let cur_idx = profiles.iter().position(|p| p.id == profile_id)?;
    let target = cur_idx as isize + delta;
    if target < 0 || (target as usize) >= len || (target as usize) == cur_idx {
        return None;
    }
    let new_idx = target as usize;
    let item = profiles.remove(cur_idx);
    profiles.insert(new_idx, item);
    Some(new_idx)
}

pub(crate) fn clean_user_path(raw: &str) -> &str {
    raw.trim().trim_matches('"').trim_matches('\'').trim()
}

pub(crate) fn file_looks_like_private_key(path: &std::path::Path) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut head = [0u8; 64];
    let n = std::io::Read::read(&mut f, &mut head).unwrap_or(0);
    let prefix = core::str::from_utf8(&head[..n]).unwrap_or("");
    prefix.trim_start().starts_with("-----BEGIN ") && prefix.contains("PRIVATE KEY")
}

// ─── Reusable Remote Directory Browser Session ───────────────────────────────

trait DirBrowsableBackend: Send {
    fn list_subdirs(&self, rel_path: &str) -> Result<Vec<String>, String>;
}

impl<B: StorageBackend> DirBrowsableBackend for B {
    fn list_subdirs(&self, rel_path: &str) -> Result<Vec<String>, String> {
        let norm = if rel_path.trim().is_empty() {
            "/"
        } else {
            rel_path.trim()
        };
        let entries = self.list_dir(norm).map_err(|e| e.to_string())?;
        let mut dirs: Vec<String> = entries
            .into_iter()
            .filter(|e| {
                e.metadata.is_dir()
                    && e.name != "."
                    && e.name != ".."
                    && !e.name.starts_with(".velolock.")
            })
            .map(|e| e.name)
            .collect();
        dirs.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()).then_with(|| a.cmp(b)));
        dirs.dedup();
        Ok(dirs)
    }
}

/// Live single-connection directory browser session used by the `Select Remote Folder` modal.
pub struct RemoteDirSession {
    inner: Box<dyn DirBrowsableBackend>,
    /// Fixed mount prefix (`"/"` for most backends; the NFS export root for `ProfileBackendKind::Nfs`).
    base_prefix: String,
    initial_rel_path: String,
}

impl RemoteDirSession {
    pub fn initial_rel_path(&self) -> &str {
        &self.initial_rel_path
    }

    pub fn display_full_path(&self, rel_path: &str) -> String {
        join_base_and_rel(&self.base_prefix, rel_path)
    }

    pub fn list_subdirs(&self, rel_path: &str) -> Result<Vec<String>, String> {
        self.inner.list_subdirs(rel_path)
    }
}

fn normalize_unix_rel_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let mut parts = Vec::new();
    for seg in replaced.split('/') {
        let s = seg.trim();
        if s.is_empty() || s == "." {
            continue;
        }
        if s == ".." {
            parts.pop();
        } else {
            parts.push(s);
        }
    }
    if parts.is_empty() {
        String::from("/")
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn join_base_and_rel(base: &str, rel: &str) -> String {
    let b = normalize_unix_rel_path(base);
    let r = normalize_unix_rel_path(rel);
    if b == "/" {
        r
    } else if r == "/" {
        b
    } else {
        format!("{b}{r}")
    }
}

/// Connects a lightweight directory-listing session for `prof` (rooted at `"/"` where supported
/// so users can freely navigate up and down the remote folder hierarchy), preserving structured
/// TLS rejection details for interactive confirmation.
pub fn connect_remote_dir_session_detailed(
    prof: &DriveProfile,
) -> Result<RemoteDirSession, ConnectFailure> {
    let requested_path = normalize_unix_rel_path(&prof.remote_root);

    match prof.backend_kind {
        ProfileBackendKind::Sftp => {
            let (cfg, _) =
                build_sftp_config_for_profile(prof, "/").map_err(ConnectFailure::plain)?;
            let backend = SftpBackend::connect(cfg.with_prewarm_data_session(false))
                .map_err(|e| ConnectFailure::from_backend("err.connect_auth_failed", "SFTP", e))?;
            Ok(RemoteDirSession {
                inner: Box::new(backend),
                base_prefix: String::from("/"),
                initial_rel_path: requested_path,
            })
        }
        ProfileBackendKind::Ftp => {
            let (cfg, _) =
                build_ftp_config_for_profile(prof, "/").map_err(ConnectFailure::plain)?;
            let backend = FtpBackend::connect(cfg).map_err(|e| {
                ConnectFailure::from_backend("err.connect_auth_failed", "FTP/FTPS", e)
            })?;
            Ok(RemoteDirSession {
                inner: Box::new(backend),
                base_prefix: String::from("/"),
                initial_rel_path: requested_path,
            })
        }
        ProfileBackendKind::OneDrive => {
            let cfg = build_onedrive_config_for_profile(prof, "/", None)
                .map_err(ConnectFailure::plain)?;
            let backend = OneDriveBackend::connect(cfg)
                .map_err(|e| ConnectFailure::from_backend("err.connect_auth_failed", "OneDrive", e))?;
            Ok(RemoteDirSession {
                inner: Box::new(backend),
                base_prefix: String::from("/"),
                initial_rel_path: requested_path,
            })
        }
        ProfileBackendKind::Dropbox => {
            let cfg = build_dropbox_config_for_profile(prof, "/", None)
                .map_err(ConnectFailure::plain)?;
            let backend = DropboxBackend::connect(cfg)
                .map_err(|e| ConnectFailure::from_backend("err.connect_auth_failed", "Dropbox", e))?;
            Ok(RemoteDirSession {
                inner: Box::new(backend),
                base_prefix: String::from("/"),
                initial_rel_path: requested_path,
            })
        }
        ProfileBackendKind::WebDav
        | ProfileBackendKind::S3
        | ProfileBackendKind::GoogleDrive => {
            let spec =
                build_cloud_config_for_profile(prof, "/").map_err(ConnectFailure::plain)?;
            let backend = CloudBackend::connect(spec.config).map_err(|e| {
                ConnectFailure::from_backend("err.connect_auth_failed", spec.display_name, e)
            })?;
            Ok(RemoteDirSession {
                inner: Box::new(backend),
                base_prefix: String::from("/"),
                initial_rel_path: requested_path,
            })
        }
        ProfileBackendKind::Smb => {
            let (cfg, _) =
                build_smb_config_for_profile(prof, "/").map_err(ConnectFailure::plain)?;
            let backend = SmbBackend::connect(cfg)
                .map_err(|e| ConnectFailure::from_backend("err.connect_auth_failed", "SMB", e))?;
            Ok(RemoteDirSession {
                inner: Box::new(backend),
                base_prefix: String::from("/"),
                initial_rel_path: requested_path,
            })
        }
        ProfileBackendKind::HttpDir => {
            let (cfg, _) =
                build_http_dir_config_for_profile(prof, "/").map_err(ConnectFailure::plain)?;
            let backend = HttpDirBackend::connect(cfg).map_err(|e| {
                ConnectFailure::from_backend("err.http_connect_failed", "HTTP", e)
            })?;
            Ok(RemoteDirSession {
                inner: Box::new(backend),
                base_prefix: String::from("/"),
                initial_rel_path: requested_path,
            })
        }
        ProfileBackendKind::Nfs => {
            let export_root = normalize_unix_rel_path(&prof.remote_root);
            let (cfg, _) = build_nfs_config_for_profile(prof, &export_root)
                .map_err(ConnectFailure::plain)?;
            let backend = NfsBackend::connect(cfg).map_err(|e| {
                let err = e.to_string();
                ConnectFailure::plain(tf("err.nfs_connect_failed", &[("error", err.as_str())]))
            })?;
            Ok(RemoteDirSession {
                inner: Box::new(backend),
                base_prefix: export_root,
                initial_rel_path: String::from("/"),
            })
        }
        ProfileBackendKind::LocalFolder => Err(ConnectFailure::plain(
            "LocalFolder uses native OS folder picker",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    #[test]
    fn test_profile_connection_verifies_local_folder_and_rejects_missing_paths() {
        let _ui_guard = crate::i18n::test_ui_locale_lock();
        let prev = crate::i18n::current_preference();
        let tmp = std::env::temp_dir().join(format!(
            "velomount_conn_test_{}",
            velomount_core::winfsp_dl::now_filetime()
        ));
        std::fs::create_dir_all(&tmp).unwrap();

        let mut prof = DriveProfile {
            backend_kind: ProfileBackendKind::LocalFolder,
            local_backing_path: tmp.to_string_lossy().into_owned(),
            ..DriveProfile::default()
        };

        crate::i18n::set_language_preference("ko");
        let ok_ko = test_profile_connection(&prof).expect("valid local folder test succeeds (ko)");
        assert!(ok_ko.dialog_body.contains("연결 성공!"));

        crate::i18n::set_language_preference("en");
        let ok_en = test_profile_connection(&prof).expect("valid local folder test succeeds (en)");
        assert!(ok_en.dialog_body.contains("Connected!"));

        prof.local_backing_path = tmp.join("__missing_subdir__").to_string_lossy().into_owned();
        assert!(
            test_profile_connection(&prof).is_err(),
            "nonexistent local backing folder must fail connection test"
        );

        crate::i18n::set_language_preference(&prev);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn unique_share_tag_preserves_clean_single_mount_and_disambiguates_same_ip_collisions() {
        let mut reserved: HashMap<String, String> = HashMap::new();

        let sftp_prof = DriveProfile {
            id: String::from("p-sftp"),
            backend_kind: ProfileBackendKind::Sftp,
            sftp_host: String::from("192.168.0.11"),
            ..DriveProfile::default()
        };
        let ftp_prof = DriveProfile {
            id: String::from("p-ftp"),
            backend_kind: ProfileBackendKind::Ftp,
            ftp_host: String::from("192.168.0.11"),
            ..DriveProfile::default()
        };
        let nfs_prof = DriveProfile {
            id: String::from("p-nfs"),
            backend_kind: ProfileBackendKind::Nfs,
            nfs_host: String::from("192.168.0.11"),
            ..DriveProfile::default()
        };

        let t1 = allocate_unique_share_tag(&preferred_share_tag_for_profile(&sftp_prof), &reserved, &sftp_prof.id);
        assert_eq!(t1, "192.168.0.11");
        reserved.insert(sftp_prof.id.clone(), t1);

        let t2 = allocate_unique_share_tag(&preferred_share_tag_for_profile(&ftp_prof), &reserved, &ftp_prof.id);
        assert_eq!(t2, "192.168.0.11_2");
        reserved.insert(ftp_prof.id.clone(), t2);

        let t3 = allocate_unique_share_tag(&preferred_share_tag_for_profile(&nfs_prof), &reserved, &nfs_prof.id);
        assert_eq!(t3, "192.168.0.11_3");
        reserved.insert(nfs_prof.id.clone(), t3);

        // Releasing slot 2 frees `_2` cleanly for subsequent mounts
        reserved.remove(&ftp_prof.id);
        let t4 = allocate_unique_share_tag("192.168.0.11", &reserved, "p-sftp-2");
        assert_eq!(t4, "192.168.0.11_2");
    }

    #[test]
    fn profile_reordering_handles_drag_and_directional_moves_cleanly() {
        fn ids(v: &[DriveProfile]) -> Vec<&str> {
            v.iter().map(|p| p.id.as_str()).collect()
        }
        let mk = |id: &str| DriveProfile {
            id: String::from(id),
            name: String::from(id),
            ..DriveProfile::default()
        };
        let mut list = vec![mk("A"), mk("B"), mk("C"), mk("D")];

        assert!(!reorder_profiles_vec(&mut list, 1, 1));
        assert!(!reorder_profiles_vec(&mut list, 9, 0));
        assert!(reorder_profiles_vec(&mut list, 0, 2));
        assert_eq!(ids(&list), vec!["B", "C", "A", "D"]);

        assert_eq!(move_profile_in_vec(&mut list, "B", -1), None);
        assert_eq!(move_profile_in_vec(&mut list, "D", 1), None);
        assert_eq!(move_profile_in_vec(&mut list, "A", -1), Some(1));
        assert_eq!(ids(&list), vec!["B", "A", "C", "D"]);
    }

    #[test]
    fn user_unc_server_and_dispatcher_budget_and_tls_prompt_policy_are_hardened() {
        let u1 = user_unc_server_for_identity("S-1-5-21-111111-222222-333333-1001");
        let u2 = user_unc_server_for_identity("S-1-5-21-111111-222222-333333-1002");
        assert!(u1.starts_with("velo-"));
        assert!(u1.len() <= 15, "UNC server must stay NetBIOS-safe <= 15 chars: {u1}");
        assert_ne!(u1, u2, "distinct Windows users must get isolated MUP UNC servers");

        assert!(dispatcher_threads_for_mount(8, false) >= 14);
        assert!(dispatcher_threads_for_mount(2, true) >= 6);
        assert!(dispatcher_threads_for_mount(2, true) <= 12);

        let mk_rej = |kind| TlsCertRejection {
            host: String::from("cloud.example.com"),
            port: 443,
            actual_sha256: String::from("SHA256:AAAA"),
            is_private_network: false,
            kind,
        };
        assert!(is_promptable_tls_rejection(&mk_rej(TlsRejectKind::UntrustedNew)));
        assert!(is_promptable_tls_rejection(&mk_rej(
            TlsRejectKind::FingerprintChanged {
                expected_sha256: String::from("SHA256:BBBB"),
            }
        )));
        assert!(
            !is_promptable_tls_rejection(&mk_rej(TlsRejectKind::WebPkiDowngrade)),
            "WebPKI downgrade MITM must NEVER offer an interactive YES/NO prompt"
        );
        assert!(
            !is_promptable_tls_rejection(&mk_rej(TlsRejectKind::WebPkiCertExpired)),
            "Expired public cert must surface dedicated expired alert, not auto-pin"
        );
        assert!(!is_promptable_tls_rejection(&mk_rej(
            TlsRejectKind::SystemRootsRejected
        )));

        // Verify TLS host/port extraction for R-1 UI reset button
        let wd_prof = DriveProfile {
            backend_kind: ProfileBackendKind::WebDav,
            webdav_endpoint: String::from("https://nas.example.com:5006/dav/"),
            ..DriveProfile::default()
        };
        assert_eq!(
            extract_tls_host_port(&wd_prof),
            Some((String::from("nas.example.com"), 5006))
        );
        let plain_http = DriveProfile {
            backend_kind: ProfileBackendKind::HttpDir,
            http_endpoint: String::from("http://192.168.0.10:8080/"),
            ..DriveProfile::default()
        };
        assert_eq!(extract_tls_host_port(&plain_http), None);
        let ftps_prof = DriveProfile {
            backend_kind: ProfileBackendKind::Ftp,
            ftp_host: String::from("192.168.0.11"),
            ftp_port: 2121,
            ftp_security: FtpSecurityKind::ExplicitTls,
            ..DriveProfile::default()
        };
        assert_eq!(
            extract_tls_host_port(&ftps_prof),
            Some((String::from("192.168.0.11"), 2121))
        );

        // Verify persistent per-profile staging dir sanitizes path traversal
        let sd = profile_staging_dir("../evil/prof_1");
        assert!(sd.ends_with("evilprof_1"));
    }

    #[test]
    fn format_human_bytes_and_volume_space_report_formatting_handle_tb_and_multivolume() {
        use velomount_core::{BackendSpace, VolumeSpaceEntry};

        let _ui_guard = crate::i18n::test_ui_locale_lock();
        let prev = crate::i18n::current_preference();
        const TIB: u64 = 1024 * 1024 * 1024 * 1024;
        const PIB: u64 = 1024 * TIB;

        assert_eq!(format_human_bytes(7 * TIB + 512 * 1024 * 1024 * 1024), "7.50 TB");
        assert_eq!(format_human_bytes(PIB), "1.00 PB");

        let report = VolumeSpaceReport {
            summary: BackendSpace {
                total_bytes: 30 * TIB,
                free_bytes: 12 * TIB,
            },
            volumes: vec![
                VolumeSpaceEntry {
                    paths: vec![
                        String::from("/Backup"),
                        String::from("/Media"),
                        String::from("/Photo"),
                        String::from("/homes"),
                    ],
                    total_bytes: 16 * TIB,
                    free_bytes: 8 * TIB,
                },
                VolumeSpaceEntry {
                    paths: vec![String::from("/Archive")],
                    total_bytes: 14 * TIB,
                    free_bytes: 4 * TIB,
                },
            ],
        };

        crate::i18n::set_language_preference("ko");
        let ko_modal = format_volume_space_modal_body(&report);
        assert!(ko_modal.contains("탐지된 볼륨 2개"));
        assert!(ko_modal.contains("12.00 TB"));
        assert!(ko_modal.contains("30.00 TB"));
        assert!(ko_modal.contains("/Backup, /Media, /Photo, /homes"));
        let ko_conn = format_volume_space_for_conn_dialog(&report);
        assert!(ko_conn.contains("인식된 볼륨 2개"));
        assert!(ko_conn.contains("/Backup, /Media 외 2개 폴더"));
        let ko_tip = format_volume_space_tooltip(&report, Some(0));
        assert!(ko_tip.contains("▸ /Backup, /Media 외 2개 폴더"));

        crate::i18n::set_language_preference("en");
        let en_modal = format_volume_space_modal_body(&report);
        assert!(en_modal.contains("Detected 2 volumes"));
        assert!(en_modal.contains("/Backup, /Media, /Photo, /homes"));
        let en_tip = format_volume_space_tooltip(&report, Some(0));
        assert!(en_tip.contains("▸ /Backup, /Media (+2 more)"));

        crate::i18n::set_language_preference(&prev);
    }

    #[test]
    fn notification_mode_filters_info_warning_and_error_notices_cleanly() {
        // Off: blocks everything
        let mut cfg_off = AppConfig::default();
        cfg_off.set_notification_mode(NotificationMode::Off);
        let mgr_off = MountManager::new(cfg_off);
        mgr_off.push_notice("t", "i", NoticeLevel::Info);
        mgr_off.push_notice("t", "w", NoticeLevel::Warning);
        mgr_off.push_notice("t", "e", NoticeLevel::Error);
        assert!(mgr_off.drain_notices().is_empty());

        // ErrorsOnly: suppresses Info (e.g. multi-drive mount chatter) while keeping Warning/Error
        let mut cfg_err = AppConfig::default();
        cfg_err.set_notification_mode(NotificationMode::ErrorsOnly);
        let mgr_err = MountManager::new(cfg_err);
        mgr_err.push_notice("t", "i", NoticeLevel::Info);
        mgr_err.push_notice("t", "w", NoticeLevel::Warning);
        mgr_err.push_notice("t", "e", NoticeLevel::Error);
        let drained_err = mgr_err.drain_notices();
        assert_eq!(drained_err.len(), 2);
        assert_eq!(drained_err[0].level, NoticeLevel::Warning);
        assert_eq!(drained_err[1].level, NoticeLevel::Error);

        // All: allows Info, Warning, Error
        let mut cfg_all = AppConfig::default();
        cfg_all.set_notification_mode(NotificationMode::All);
        let mgr_all = MountManager::new(cfg_all);
        mgr_all.push_notice("t", "i", NoticeLevel::Info);
        mgr_all.push_notice("t", "w", NoticeLevel::Warning);
        mgr_all.push_notice("t", "e", NoticeLevel::Error);
        assert_eq!(mgr_all.drain_notices().len(), 3);
    }

    struct StubActiveMount {
        unmounted: Arc<AtomicBool>,
    }

    impl ActiveMountHandle for StubActiveMount {
        fn refresh_caches(&self) {}
        fn active_locks(&self) -> Vec<LockSnapshotEntry> {
            Vec::new()
        }
        fn pending_uploads(&self) -> usize {
            0
        }
        fn transfer_snapshot(&self) -> VfsTransferSnapshot {
            VfsTransferSnapshot::default()
        }
        fn volume_space_report(&self, _force_refresh: bool) -> Result<VolumeSpaceReport, String> {
            Err(String::from("stub"))
        }
        fn cached_volume_space_report(&self) -> Option<(VolumeSpaceReport, Duration)> {
            None
        }
        fn trigger_volume_space_refresh_async(&self, _notify_hwnd: isize, _force_backend: bool) {}
        fn force_unlock_all(&self) -> usize {
            0
        }
        fn flush_and_unmount(&self) {
            self.unmounted.store(true, Ordering::Release);
        }
    }

    fn wait_until<F: Fn() -> bool>(timeout: Duration, cond: F) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        cond()
    }

    #[test]
    fn connect_failure_boot_retry_classification_only_retries_transient_io_or_timeout() {
        let io_fail = ConnectFailure::from_backend(
            "err.connect_auth_failed",
            "WebDAV",
            BackendError::Io(String::from("connection refused")),
        );
        assert!(io_fail.retryable_on_boot);

        let timeout_fail = ConnectFailure::from_backend(
            "err.nfs_connect_failed",
            "NFS",
            BackendError::Timeout,
        );
        assert!(timeout_fail.retryable_on_boot);

        for non_retryable in [
            BackendError::PermissionDenied,
            BackendError::NotFound,
            BackendError::InvalidPath,
            BackendError::Unsupported,
            BackendError::TlsUntrusted(TlsCertRejection {
                host: String::from("127.0.0.1"),
                port: 4443,
                actual_sha256: String::from("SHA256:TEST"),
                is_private_network: true,
                kind: TlsRejectKind::UntrustedNew,
            }),
        ] {
            let f = ConnectFailure::from_backend("err.connect_auth_failed", "SFTP", non_retryable);
            assert!(
                !f.retryable_on_boot,
                "non-transient error must never auto-retry on boot: {}",
                f.message
            );
        }
        assert!(!ConnectFailure::plain("config error").retryable_on_boot);
    }

    #[test]
    fn boot_auto_mount_delay_cancel_and_immediate_override_work_without_error_notices() {
        let _ui_guard = crate::i18n::test_ui_locale_lock();
        let mut cfg = AppConfig::default();
        cfg.set_notification_mode(NotificationMode::All);
        let prof = DriveProfile {
            id: String::from("mega-delay"),
            name: String::from("MEGA"),
            drive_letter: String::from("Z:"),
            backend_kind: ProfileBackendKind::WebDav,
            webdav_endpoint: String::from("http://127.0.0.1:4443/"),
            auto_mount: true,
            auto_mount_delay_secs: 40,
            ..DriveProfile::default()
        };
        cfg.profiles.push(prof.clone());

        let mgr = MountManager::new(cfg);
        let attempts = Arc::new(AtomicU64::new(0));
        let unmounted = Arc::new(AtomicBool::new(false));
        {
            let mut g = mgr.inner.lock().unwrap();
            g.wait_tick_duration = Duration::from_millis(20);
            let a = Arc::clone(&attempts);
            let u = Arc::clone(&unmounted);
            g.test_mount_hook = Some(Arc::new(move |_| {
                a.fetch_add(1, Ordering::SeqCst);
                Ok((
                    String::from("Z:"),
                    Arc::new(StubActiveMount {
                        unmounted: Arc::clone(&u),
                    }),
                ))
            }));
        }

        // 1. Start delayed background auto-mount, verify Waiting state, then cancel cleanly (< 200ms)
        mgr.start_mount_background_async(&prof.id);
        assert!(
            wait_until(Duration::from_secs(2), || {
                matches!(
                    mgr.snapshot().first().map(|(_, s)| s),
                    Some(MountState::Waiting {
                        retry_attempt: 0,
                        ..
                    })
                )
            }),
            "profile must enter initial delay Waiting state"
        );
        let cancel_t0 = Instant::now();
        assert!(mgr.cancel_pending_auto_mount(&prof.id));
        assert!(cancel_t0.elapsed() < Duration::from_millis(200));
        assert_eq!(
            mgr.snapshot().first().map(|(_, s)| s),
            Some(&MountState::Stopped)
        );
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(attempts.load(Ordering::SeqCst), 0);
        assert!(
            mgr.drain_notices().is_empty(),
            "cancelling wait must emit zero tray notifications"
        );

        // 2. Start delayed background auto-mount again, then click Connect Now (interactive override)
        mgr.start_mount_background_async(&prof.id);
        assert!(wait_until(Duration::from_secs(2), || {
            matches!(
                mgr.snapshot().first().map(|(_, s)| s),
                Some(MountState::Waiting { .. })
            )
        }));
        let override_t0 = Instant::now();
        mgr.start_mount_async(&prof.id);
        assert!(
            wait_until(Duration::from_secs(2), || {
                matches!(
                    mgr.snapshot().first().map(|(_, s)| s),
                    Some(MountState::Mounted { .. })
                )
            }),
            "interactive Connect Now must supersede pending wait and mount immediately"
        );
        assert!(
            override_t0.elapsed() < Duration::from_millis(300),
            "interactive Connect Now should not wait for remaining delay ticks"
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        let notices = mgr.drain_notices();
        assert!(
            notices.iter().all(|n| n.level != NoticeLevel::Error),
            "immediate connect override must not produce any error notice"
        );

        // Clean shutdown
        mgr.unmount_all_blocking();
        assert!(unmounted.load(Ordering::Acquire));
    }

    #[test]
    fn boot_auto_mount_smart_retry_3_6_12_is_silent_on_intermediate_failures_and_notifies_at_most_once() {
        let _ui_guard = crate::i18n::test_ui_locale_lock();
        assert_eq!(BOOT_RETRY_BACKOFF_SECS, &[3, 6, 12]);

        let make_mgr = |hook: TestMountHook| {
            let mut cfg = AppConfig::default();
            cfg.set_notification_mode(NotificationMode::ErrorsOnly);
            let prof = DriveProfile {
                id: String::from("mega-retry"),
                name: String::from("MEGA"),
                drive_letter: String::from("Z:"),
                backend_kind: ProfileBackendKind::WebDav,
                webdav_endpoint: String::from("http://127.0.0.1:4443/"),
                auto_mount: true,
                auto_mount_delay_secs: 0,
                ..DriveProfile::default()
            };
            cfg.profiles.push(prof.clone());
            let mgr = MountManager::new(cfg);
            {
                let mut g = mgr.inner.lock().unwrap();
                g.wait_tick_duration = Duration::from_millis(10);
                g.test_mount_hook = Some(hook);
            }
            (mgr, prof)
        };

        // Case A: Fails twice with transient Io (3s -> 6s), succeeds on 3rd attempt -> ZERO error notices!
        let tries_a = Arc::new(AtomicU64::new(0));
        let tries_a_hook = Arc::clone(&tries_a);
        let (mgr_a, prof_a) = make_mgr(Arc::new(move |_| {
            let n = tries_a_hook.fetch_add(1, Ordering::SeqCst);
            if n < 2 {
                Err(ConnectFailure::from_backend(
                    "err.connect_auth_failed",
                    "WebDAV",
                    BackendError::Io(String::from("127.0.0.1:4443 connection refused")),
                ))
            } else {
                Ok((
                    String::from("Z:"),
                    Arc::new(StubActiveMount {
                        unmounted: Arc::new(AtomicBool::new(false)),
                    }),
                ))
            }
        }));
        mgr_a.start_mount_background_async(&prof_a.id);
        assert!(
            wait_until(Duration::from_secs(3), || {
                matches!(
                    mgr_a.snapshot().first().map(|(_, s)| s),
                    Some(MountState::Mounted { .. })
                )
            }),
            "boot auto-mount must succeed on 3rd attempt after 3s + 6s retries"
        );
        assert_eq!(tries_a.load(Ordering::SeqCst), 3);
        let notices_a = mgr_a.drain_notices();
        assert!(
            notices_a.is_empty(),
            "transient retries that recover MUST emit 0 error notices, got: {}",
            notices_a.len()
        );
        mgr_a.unmount_all_blocking();

        // Case B: Exhausts all 4 attempts (initial + 3s + 6s + 12s) -> EXACTLY 1 error notice (zero spam!)
        let tries_b = Arc::new(AtomicU64::new(0));
        let tries_b_hook = Arc::clone(&tries_b);
        let (mgr_b, prof_b) = make_mgr(Arc::new(move |_| {
            tries_b_hook.fetch_add(1, Ordering::SeqCst);
            Err(ConnectFailure::from_backend(
                "err.connect_auth_failed",
                "WebDAV",
                BackendError::Io(String::from("still offline")),
            ))
        }));
        mgr_b.start_mount_background_async(&prof_b.id);
        assert!(
            wait_until(Duration::from_secs(4), || {
                matches!(
                    mgr_b.snapshot().first().map(|(_, s)| s),
                    Some(MountState::Error(_))
                )
            }),
            "boot auto-mount must end in Error after exhausting 3-6-12 retries"
        );
        assert_eq!(
            tries_b.load(Ordering::SeqCst),
            (1 + BOOT_RETRY_BACKOFF_SECS.len()) as u64
        );
        let notices_b = mgr_b.drain_notices();
        assert_eq!(
            notices_b.len(),
            1,
            "exhausted boot retries MUST emit exactly 1 error notice (no ding-ding-ding spam)"
        );
        assert_eq!(notices_b[0].level, NoticeLevel::Error);

        // Case C: Non-retryable PermissionDenied on attempt 0 -> 1 attempt only (fail2ban-safe) + 1 notice
        let tries_c = Arc::new(AtomicU64::new(0));
        let tries_c_hook = Arc::clone(&tries_c);
        let (mgr_c, prof_c) = make_mgr(Arc::new(move |_| {
            tries_c_hook.fetch_add(1, Ordering::SeqCst);
            Err(ConnectFailure::from_backend(
                "err.connect_auth_failed",
                "SFTP",
                BackendError::PermissionDenied,
            ))
        }));
        mgr_c.start_mount_background_async(&prof_c.id);
        assert!(wait_until(Duration::from_secs(2), || {
            matches!(
                mgr_c.snapshot().first().map(|(_, s)| s),
                Some(MountState::Error(_))
            )
        }));
        assert_eq!(tries_c.load(Ordering::SeqCst), 1);
        assert_eq!(mgr_c.drain_notices().len(), 1);

        // Case D: Explicit user click (`start_mount_async`) NEVER retries silently — 1 attempt, instant feedback
        let tries_d = Arc::new(AtomicU64::new(0));
        let tries_d_hook = Arc::clone(&tries_d);
        let (mgr_d, prof_d) = make_mgr(Arc::new(move |_| {
            tries_d_hook.fetch_add(1, Ordering::SeqCst);
            Err(ConnectFailure::from_backend(
                "err.connect_auth_failed",
                "WebDAV",
                BackendError::Io(String::from("refused")),
            ))
        }));
        mgr_d.start_mount_async(&prof_d.id);
        assert!(wait_until(Duration::from_secs(2), || {
            matches!(
                mgr_d.snapshot().first().map(|(_, s)| s),
                Some(MountState::Error(_))
            )
        }));
        assert_eq!(tries_d.load(Ordering::SeqCst), 1);
        assert_eq!(mgr_d.drain_notices().len(), 1);
    }

    #[test]
    fn slow_space_and_unlock_rpcs_do_not_hold_manager_lock() {
        use std::sync::Barrier;

        struct BlockingRpcMount {
            entered: Arc<Barrier>,
            release: Arc<Barrier>,
        }

        impl ActiveMountHandle for BlockingRpcMount {
            fn refresh_caches(&self) {}
            fn active_locks(&self) -> Vec<LockSnapshotEntry> {
                Vec::new()
            }
            fn pending_uploads(&self) -> usize {
                0
            }
            fn transfer_snapshot(&self) -> VfsTransferSnapshot {
                VfsTransferSnapshot::default()
            }
            fn volume_space_report(&self, _force_refresh: bool) -> Result<VolumeSpaceReport, String> {
                self.entered.wait();
                self.release.wait();
                Ok(VolumeSpaceReport {
                    summary: velomount_core::BackendSpace::default(),
                    volumes: Vec::new(),
                })
            }
            fn cached_volume_space_report(&self) -> Option<(VolumeSpaceReport, Duration)> {
                None
            }
            fn trigger_volume_space_refresh_async(&self, _notify_hwnd: isize, _force_backend: bool) {}
            fn force_unlock_all(&self) -> usize {
                self.entered.wait();
                self.release.wait();
                1
            }
            fn flush_and_unmount(&self) {}
        }

        let mut cfg = AppConfig::default();
        let prof = DriveProfile {
            id: String::from("rpc-lock-test"),
            name: String::from("SlowNAS"),
            ..DriveProfile::default()
        };
        cfg.profiles.push(prof.clone());
        let mgr = MountManager::new(cfg);

        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        {
            let mut g = mgr.inner.lock().unwrap();
            g.active_hosts.insert(
                prof.id.clone(),
                Arc::new(BlockingRpcMount {
                    entered: Arc::clone(&entered),
                    release: Arc::clone(&release),
                }),
            );
            g.states.insert(
                prof.id.clone(),
                MountState::Mounted {
                    drive: String::from("Z:"),
                },
            );
        }

        // 1. Slow `profile_volume_space_report` must not block `MountManager::snapshot()`
        let m1 = Arc::clone(&mgr);
        let pid1 = prof.id.clone();
        let t1 = std::thread::spawn(move || m1.profile_volume_space_report(&pid1, true));
        entered.wait();
        let snap1 = mgr.snapshot();
        assert_eq!(snap1.len(), 1);
        release.wait();
        assert!(t1.join().unwrap().is_ok());

        // 2. Slow `force_unlock_profile_locks` must not block `MountManager::snapshot()`
        let m2 = Arc::clone(&mgr);
        let pid2 = prof.id.clone();
        let t2 = std::thread::spawn(move || m2.force_unlock_profile_locks(&pid2));
        entered.wait();
        let snap2 = mgr.snapshot();
        assert_eq!(snap2.len(), 1);
        release.wait();
        assert_eq!(t2.join().unwrap(), 1);
    }

    #[test]
    fn make_mount_options_respects_profile_mount_mode_and_unique_serial() {
        let net_prof = DriveProfile {
            id: String::from("prof-net-1"),
            mount_mode: DriveMountMode::Network,
            ..DriveProfile::default()
        };
        let disk_prof_a = DriveProfile {
            id: String::from("prof-disk-a"),
            mount_mode: DriveMountMode::LocalDisk,
            ..DriveProfile::default()
        };
        let disk_prof_b = DriveProfile {
            id: String::from("prof-disk-b"),
            mount_mode: DriveMountMode::LocalDisk,
            ..DriveProfile::default()
        };

        let net_opts = make_mount_options(&net_prof, "nas", "VeloSFTP", false, 12);
        assert!(matches!(
            net_opts.mode,
            velomount_core::winfsp_dl::MountMode::Network { ref share, .. } if share == "nas"
        ));
        assert_ne!(net_opts.volume_serial_number, 0);

        let disk_opts_a = make_mount_options(&disk_prof_a, "cloud", "VeloWebDAV", true, 12);
        let disk_opts_b = make_mount_options(&disk_prof_b, "cloud", "VeloWebDAV", false, 12);
        assert_eq!(disk_opts_a.mode, velomount_core::winfsp_dl::MountMode::Disk);
        assert!(disk_opts_a.read_only);
        assert_eq!(disk_opts_b.mode, velomount_core::winfsp_dl::MountMode::Disk);
        assert!(!disk_opts_b.read_only);
        assert_ne!(disk_opts_a.volume_serial_number, 0);
        assert_ne!(disk_opts_b.volume_serial_number, 0);
        assert_ne!(
            disk_opts_a.volume_serial_number,
            disk_opts_b.volume_serial_number,
            "distinct LocalDisk profiles must receive distinct deterministic volume serials"
        );
        assert_eq!(
            disk_opts_a.volume_serial_number,
            volume_serial_for_profile("prof-disk-a")
        );
    }
}
