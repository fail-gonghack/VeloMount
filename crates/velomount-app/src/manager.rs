// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Thread-safe multi-profile mount lifecycle manager (`MountManager`).
//!
//! Executes blocking SFTP handshakes and `FileSystemHost::mount` / `unmount` calls on
//! background worker threads and notifies the Win32 tray loop via `WM_APP_MOUNT_UPDATED`.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use velomount_core::{
    winfsp_dl::{FileSystemHost, MountOptions},
    ChunkCacheConfig, CloudBackend, CloudConfig, CloudProvider, FtpBackend, FtpConfig,
    FtpEncoding, FtpSecurityMode, HostKeyPolicy, HttpDirAuth, HttpDirBackend, HttpDirConfig,
    LocalBackend, NfsBackend, NfsConfig, SftpAuth, SftpBackend, SftpConfig, SmbBackend, SmbConfig,
    StagingConfig, StorageBackend, TlsCertPolicy, UploadErrorHook, VeloVfs, VeloVfsConfig,
    WriteStrategy,
};

use crate::config::{
    default_known_hosts_path, default_known_tls_certs_path, AppConfig, DriveProfile,
    FtpSecurityKind, HostKeyMode, ProfileBackendKind, SftpAuthKind, TlsTrustKind,
};
use crate::win32_ui::{PostMessageW, WM_APP_MOUNT_UPDATED, WM_APP_NOTIFICATION};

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
}

/// Live runtime status of a `DriveProfile`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MountState {
    Stopped,
    Connecting,
    Mounted { drive: String },
    Unmounting,
    Error(String),
}

impl MountState {
    pub fn display_korean(&self) -> String {
        match self {
            Self::Stopped => String::from("중지됨"),
            Self::Connecting => String::from("연결 중..."),
            Self::Mounted { drive } => format!("마운트됨 ({drive})"),
            Self::Unmounting => String::from("해제 중..."),
            Self::Error(msg) => format!("오류: {msg}"),
        }
    }

    pub fn mounted_drive(&self) -> Option<&str> {
        match self {
            Self::Mounted { drive } => Some(drive.as_str()),
            _ => None,
        }
    }
}

/// Outcome of an asynchronous pre-mount `[연결 테스트]` probe.
#[derive(Clone, Debug)]
pub struct ConnectionTestReport {
    /// Single-line status summary displayed in the Settings window status bar.
    pub status_bar_summary: String,
    /// Multi-line Korean diagnostic summary displayed in the result dialog.
    pub dialog_body: String,
}

/// Polymorphic live mount guard erasing the concrete `StorageBackend` type.
trait ActiveMountHandle: Send {
    fn refresh_caches(&self);
    fn flush_and_unmount(&mut self);
}

struct HostedVfs<B: StorageBackend> {
    host: FileSystemHost<VeloVfs<B>>,
}

impl<B: StorageBackend> ActiveMountHandle for HostedVfs<B> {
    fn refresh_caches(&self) {
        self.host.fs().clear_caches();
    }

    fn flush_and_unmount(&mut self) {
        let _ = self
            .host
            .fs()
            .flush_pending_uploads(Duration::from_secs(10));
        self.host.unmount();
    }
}

struct ManagerInner {
    config: AppConfig,
    states: HashMap<String, MountState>,
    active_hosts: HashMap<String, Box<dyn ActiveMountHandle>>,
    pending_notices: VecDeque<TrayNotice>,
    notify_hwnd: isize,
}

/// Shared application controller coordinating saved profiles and live WinFsp mounts.
pub struct MountManager {
    inner: Mutex<ManagerInner>,
}

impl MountManager {
    pub fn new(config: AppConfig) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(ManagerInner {
                config,
                states: HashMap::new(),
                active_hosts: HashMap::new(),
                pending_notices: VecDeque::new(),
                notify_hwnd: 0,
            }),
        })
    }

    pub fn set_notify_hwnd(&self, hwnd: isize) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .notify_hwnd = hwnd;
    }

    pub fn notifications_enabled(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .config
            .notifications_enabled
    }

    pub fn set_notifications_enabled(&self, enabled: bool) -> Result<(), String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.config.notifications_enabled = enabled;
        guard.config.save_default()
    }

    pub fn push_notice(
        &self,
        title: impl Into<String>,
        body: impl Into<String>,
        level: NoticeLevel,
    ) {
        let hwnd = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if !guard.config.notifications_enabled {
                return;
            }
            if guard.pending_notices.len() >= 16 {
                guard.pending_notices.pop_front();
            }
            guard.pending_notices.push_back(TrayNotice {
                title: title.into(),
                body: body.into(),
                level,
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

    pub fn upsert_profile(&self, profile: DriveProfile) -> Result<(), String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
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
        guard.config.save_default()
    }

    pub fn delete_profile(&self, profile_id: &str) -> Result<(), String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.active_hosts.contains_key(profile_id) {
            return Err(String::from("마운트 중인 프로필은 먼저 마운트 해제 후 삭제해 주세요."));
        }
        guard.config.profiles.retain(|p| p.id != profile_id);
        guard.states.remove(profile_id);
        guard.config.save_default()
    }

    pub fn duplicate_profile(&self, profile_id: &str) -> Result<DriveProfile, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let src = guard
            .config
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| String::from("복제할 프로필을 찾을 수 없습니다."))?;
        let copy = src.duplicate_with_new_id();
        guard.config.profiles.push(copy.clone());
        guard.config.save_default()?;
        Ok(copy)
    }

    /// Starts mounting `profile_id` asynchronously on a background worker thread.
    pub fn start_mount_async(self: &Arc<Self>, profile_id: &str) {
        let profile = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.active_hosts.contains_key(profile_id)
                || matches!(
                    guard.states.get(profile_id),
                    Some(MountState::Connecting | MountState::Unmounting)
                )
            {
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
            guard
                .states
                .insert(prof.id.clone(), MountState::Connecting);
            prof
        };
        self.post_ui_update();

        let mgr = self.clone();
        std::thread::Builder::new()
            .name(format!("velomount-connect-{}", profile.id))
            .spawn(move || {
                let upload_hook = mgr.make_upload_error_hook(profile.name.clone());
                let res = build_and_mount_profile(&profile, Some(upload_hook));
                let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                let notice = match res {
                    Ok((drive, handle)) => {
                        guard.active_hosts.insert(profile.id.clone(), handle);
                        guard
                            .states
                            .insert(profile.id.clone(), MountState::Mounted { drive: drive.clone() });
                        let ro_note = if profile.read_only { " (읽기 전용)" } else { "" };
                        Some((
                            String::from("VeloMount — 마운트 완료"),
                            format!(
                                "'{}' 드라이브가 {drive}\\ 에 연결되었습니다{ro_note}.",
                                profile.name
                            ),
                            NoticeLevel::Info,
                        ))
                    }
                    Err(err_msg) => {
                        guard
                            .states
                            .insert(profile.id.clone(), MountState::Error(err_msg.clone()));
                        Some((
                            String::from("VeloMount — 연결 실패"),
                            format!("'{}' 마운트 실패: {err_msg}", profile.name),
                            NoticeLevel::Error,
                        ))
                    }
                };
                drop(guard);
                mgr.post_ui_update();
                if let Some((title, body, level)) = notice {
                    mgr.push_notice(title, body, level);
                }
            })
            .ok();
    }

    fn make_upload_error_hook(self: &Arc<Self>, profile_name: String) -> UploadErrorHook {
        let weak_mgr = Arc::downgrade(self);
        Arc::new(move |remote_path, err| {
            if let Some(mgr) = weak_mgr.upgrade() {
                mgr.push_notice(
                    "VeloMount — 백그라운드 업로드 실패",
                    format!("[{profile_name}] '{remote_path}' 업로드 오류: {err}"),
                    NoticeLevel::Warning,
                );
            }
        })
    }

    /// Synchronously mounts `profile_id` (used for `--self-test` deterministic verification).
    pub fn mount_blocking(self: &Arc<Self>, profile_id: &str) -> Result<String, String> {
        let profile = {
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
            guard
                .states
                .insert(prof.id.clone(), MountState::Connecting);
            prof
        };

        let upload_hook = self.make_upload_error_hook(profile.name.clone());
        match build_and_mount_profile(&profile, Some(upload_hook)) {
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
                self.post_ui_update();
                Ok(drive)
            }
            Err(e) => {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.states.insert(profile.id, MountState::Error(e.clone()));
                drop(guard);
                self.post_ui_update();
                Err(e)
            }
        }
    }

    /// Starts unmounting `profile_id` asynchronously on a background worker thread.
    pub fn start_unmount_async(self: &Arc<Self>, profile_id: &str) {
        let handle = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Some(h) = guard.active_hosts.remove(profile_id) else {
                guard
                    .states
                    .insert(profile_id.to_string(), MountState::Stopped);
                return;
            };
            guard
                .states
                .insert(profile_id.to_string(), MountState::Unmounting);
            h
        };
        self.post_ui_update();

        let id_owned = profile_id.to_string();
        let mgr = self.clone();
        std::thread::Builder::new()
            .name(format!("velomount-unmount-{id_owned}"))
            .spawn(move || {
                let mut h = handle;
                h.flush_and_unmount();
                drop(h);
                {
                    let mut guard = mgr.inner.lock().unwrap_or_else(|e| e.into_inner());
                    guard.states.insert(id_owned, MountState::Stopped);
                }
                mgr.post_ui_update();
            })
            .ok();
    }

    /// Clears cached metadata, directory snapshots, negative lookups, and read chunks
    /// for an actively mounted profile without disturbing background staged uploads.
    pub fn refresh_profile_caches(&self, profile_id: &str) -> bool {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(handle) = guard.active_hosts.get(profile_id) {
            handle.refresh_caches();
            true
        } else {
            false
        }
    }

    /// Flushes and unmounts ALL active drives synchronously (called on Tray `Exit` or `Unmount All`).
    pub fn unmount_all_blocking(&self) {
        let handles: Vec<(String, Box<dyn ActiveMountHandle>)> = {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.active_hosts.drain().collect()
        };
        for (id, mut h) in handles {
            h.flush_and_unmount();
            drop(h);
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.states.insert(id, MountState::Stopped);
        }
        self.post_ui_update();
    }
}

fn build_and_mount_profile(
    prof: &DriveProfile,
    upload_error_hook: Option<UploadErrorHook>,
) -> Result<(String, Box<dyn ActiveMountHandle>), String> {
    let chunk_bytes = prof.chunk_size_mib.clamp(1, 16) * 1024 * 1024;
    let max_cache_bytes = prof.max_cache_mib.max(prof.chunk_size_mib).clamp(16, 4096) * 1024 * 1024;

    let is_sftp_low_spec =
        prof.backend_kind == ProfileBackendKind::Sftp && prof.sftp_low_spec_server;
    let effective_read_only = prof.read_only || prof.backend_kind == ProfileBackendKind::HttpDir;
    let default_cc = ChunkCacheConfig::default();
    let vfs_cfg = VeloVfsConfig {
        volume_label: if prof.volume_label.trim().is_empty() {
            String::from("VeloDrive")
        } else {
            prof.volume_label.trim().to_string()
        },
        read_only: effective_read_only,
        max_concurrent_reads: if is_sftp_low_spec {
            prof.max_concurrent_reads.clamp(1, 2)
        } else {
            prof.max_concurrent_reads.clamp(1, 32)
        },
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
            ..default_cc
        },
        staging: StagingConfig {
            on_upload_error: upload_error_hook,
            ..StagingConfig::default()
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

    match prof.backend_kind {
        ProfileBackendKind::WebDav
        | ProfileBackendKind::S3
        | ProfileBackendKind::GoogleDrive
        | ProfileBackendKind::OneDrive => {
            let spec = build_cloud_config_for_profile(prof, remote_root)?;
            let backend = Arc::new(
                CloudBackend::connect(spec.config)
                    .map_err(|e| format!("{} 연결/인증 실패: {e}", spec.display_name))?,
            );
            let vfs =
                VeloVfs::new(backend, vfs_cfg).map_err(|e| format!("VFS 생성 실패: {e}"))?;
            let mut host = FileSystemHost::new(
                vfs,
                MountOptions::network("velomount", spec.share_tag)
                    .with_file_system_name(spec.fs_name)
                    .with_read_only(prof.read_only),
            )
            .map_err(|e| format!("WinFsp 호스트 생성 실패: {e}"))?;

            let actual_mp = host
                .mount(mp_arg)
                .map_err(|e| format!("마운트 실패: {e}"))?;
            Ok((actual_mp, Box::new(HostedVfs { host })))
        }
        ProfileBackendKind::LocalFolder => {
            let path_str = clean_user_path(&prof.local_backing_path);
            if path_str.is_empty() {
                return Err(String::from("로컬 원본 폴더 경로를 입력해 주세요."));
            }
            let strategy = if prof.local_staged_mode {
                WriteStrategy::StageAndUpload
            } else {
                WriteStrategy::DirectRandomWrite
            };
            let backend = Arc::new(
                LocalBackend::new(path_str, strategy)
                    .map_err(|e| format!("로컬 폴더 초기화 실패: {e}"))?,
            );
            let vfs =
                VeloVfs::new(backend, vfs_cfg).map_err(|e| format!("VFS 생성 실패: {e}"))?;
            let share_tag = sanitize_share_tag(&prof.name);
            let mut host = FileSystemHost::new(
                vfs,
                MountOptions::network("velomount", share_tag)
                    .with_file_system_name("VeloFS")
                    .with_read_only(prof.read_only),
            )
            .map_err(|e| format!("WinFsp 호스트 생성 실패: {e}"))?;

            let actual_mp = host
                .mount(mp_arg)
                .map_err(|e| format!("마운트 실패: {e}"))?;
            Ok((actual_mp, Box::new(HostedVfs { host })))
        }
        ProfileBackendKind::Ftp => {
            let (ftp_cfg, share_tag) = build_ftp_config_for_profile(prof, remote_root)?;
            let backend = Arc::new(
                FtpBackend::connect(ftp_cfg)
                    .map_err(|e| format!("FTP/FTPS 연결/인증 실패: {e}"))?,
            );
            let vfs =
                VeloVfs::new(backend, vfs_cfg).map_err(|e| format!("VFS 생성 실패: {e}"))?;
            let mut host = FileSystemHost::new(
                vfs,
                MountOptions::network("velomount", share_tag)
                    .with_file_system_name("VeloFTP")
                    .with_read_only(effective_read_only),
            )
            .map_err(|e| format!("WinFsp 호스트 생성 실패: {e}"))?;

            let actual_mp = host
                .mount(mp_arg)
                .map_err(|e| format!("마운트 실패: {e}"))?;
            Ok((actual_mp, Box::new(HostedVfs { host })))
        }
        ProfileBackendKind::Smb => {
            let (smb_cfg, share_tag) = build_smb_config_for_profile(prof, remote_root)?;
            let backend = Arc::new(
                SmbBackend::connect(smb_cfg)
                    .map_err(|e| format!("SMB 연결/인증 실패: {e}"))?,
            );
            let vfs =
                VeloVfs::new(backend, vfs_cfg).map_err(|e| format!("VFS 생성 실패: {e}"))?;
            let mut host = FileSystemHost::new(
                vfs,
                MountOptions::network("velomount", share_tag)
                    .with_file_system_name("VeloSMB")
                    .with_read_only(effective_read_only),
            )
            .map_err(|e| format!("WinFsp 호스트 생성 실패: {e}"))?;

            let actual_mp = host
                .mount(mp_arg)
                .map_err(|e| format!("마운트 실패: {e}"))?;
            Ok((actual_mp, Box::new(HostedVfs { host })))
        }
        ProfileBackendKind::Nfs => {
            let (nfs_cfg, share_tag) = build_nfs_config_for_profile(prof, remote_root)?;
            let backend = Arc::new(
                NfsBackend::connect(nfs_cfg)
                    .map_err(|e| format!("NFSv3 연결/마운트 실패: {e}"))?,
            );
            let vfs =
                VeloVfs::new(backend, vfs_cfg).map_err(|e| format!("VFS 생성 실패: {e}"))?;
            let mut host = FileSystemHost::new(
                vfs,
                MountOptions::network("velomount", share_tag)
                    .with_file_system_name("VeloNFS")
                    .with_read_only(effective_read_only),
            )
            .map_err(|e| format!("WinFsp 호스트 생성 실패: {e}"))?;

            let actual_mp = host
                .mount(mp_arg)
                .map_err(|e| format!("마운트 실패: {e}"))?;
            Ok((actual_mp, Box::new(HostedVfs { host })))
        }
        ProfileBackendKind::HttpDir => {
            let (http_cfg, share_tag) = build_http_dir_config_for_profile(prof, remote_root)?;
            let backend = Arc::new(
                HttpDirBackend::connect(http_cfg)
                    .map_err(|e| format!("HTTP 웹 폴더 연결 실패: {e}"))?,
            );
            let vfs =
                VeloVfs::new(backend, vfs_cfg).map_err(|e| format!("VFS 생성 실패: {e}"))?;
            let mut host = FileSystemHost::new(
                vfs,
                MountOptions::network("velomount", share_tag)
                    .with_file_system_name("VeloHTTP")
                    .with_read_only(true),
            )
            .map_err(|e| format!("WinFsp 호스트 생성 실패: {e}"))?;

            let actual_mp = host
                .mount(mp_arg)
                .map_err(|e| format!("마운트 실패: {e}"))?;
            Ok((actual_mp, Box::new(HostedVfs { host })))
        }
        ProfileBackendKind::Sftp => {
            let (sftp_cfg, share_tag) = build_sftp_config_for_profile(prof, remote_root)?;
            let backend = Arc::new(
                SftpBackend::connect(sftp_cfg)
                    .map_err(|e| format!("SFTP 연결/인증 실패: {e}"))?,
            );
            let vfs =
                VeloVfs::new(backend, vfs_cfg).map_err(|e| format!("VFS 생성 실패: {e}"))?;
            let mut host = FileSystemHost::new(
                vfs,
                MountOptions::network("velomount", share_tag)
                    .with_file_system_name("VeloSFTP")
                    .with_read_only(prof.read_only),
            )
            .map_err(|e| format!("WinFsp 호스트 생성 실패: {e}"))?;

            let actual_mp = host
                .mount(mp_arg)
                .map_err(|e| format!("마운트 실패: {e}"))?;
            Ok((actual_mp, Box::new(HostedVfs { host })))
        }
    }
}

struct PreparedCloudProfile {
    config: CloudConfig,
    display_name: &'static str,
    fs_name: &'static str,
    share_tag: String,
    target_desc: String,
}

fn resolve_profile_tls_policy(prof: &DriveProfile) -> Result<TlsCertPolicy, String> {
    match prof.tls_trust_mode {
        TlsTrustKind::SystemRoots => Ok(TlsCertPolicy::SystemRoots),
        TlsTrustKind::TrustOnFirstUse => Ok(TlsCertPolicy::TrustOnFirstUse {
            path: default_known_tls_certs_path(),
        }),
        TlsTrustKind::PinSha256 => {
            let pin = prof.tls_pin_sha256.trim();
            if pin.is_empty() {
                return Err(String::from(
                    "고정할 서버 TLS 인증서 SHA256 지문을 입력해 주세요.",
                ));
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
        return Err(String::from("FTP/FTPS 서버 주소를 입력해 주세요."));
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
        return Err(String::from(
            "SMB 서버 주소와 공유 이름(예: veloshare)을 모두 입력해 주세요.",
        ));
    }
    let user = prof.smb_user.trim();
    if user.is_empty() {
        return Err(String::from("SMB 로그인 계정을 입력해 주세요."));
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
        return Err(String::from("NFS 서버 주소를 입력해 주세요."));
    }
    if remote_root.trim().is_empty() || remote_root.trim() == "/" {
        return Err(String::from(
            "NFS 서버의 익스포트(Export) 경로를 입력해 주세요. (예: /srv/nfs 또는 /volume1/media)",
        ));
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
        return Err(String::from(
            "HTTP/HTTPS 웹 폴더 주소를 입력해 주세요. (예: http://192.168.0.11:8088)",
        ));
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
                return Err(String::from(
                    "WebDAV 엔드포인트 URL을 입력해 주세요. (예: https://nas.example.com/dav)",
                ));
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
                share_tag: sanitize_share_tag(&prof.name),
                target_desc: endpoint.to_string(),
            })
        }
        ProfileBackendKind::S3 => {
            let bucket = prof.s3_bucket.trim();
            if bucket.is_empty() {
                return Err(String::from("S3 버킷 이름을 입력해 주세요."));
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
                share_tag: sanitize_share_tag(bucket),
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
                return Err(String::from(
                    "Google Drive OAuth2 Access Token 또는 Refresh Token(+ Client ID/Secret)을 입력해 주세요.",
                ));
            }
            if refresh_token.is_some() && (client_id.is_none() || client_secret.is_none()) {
                return Err(String::from(
                    "Google Drive Refresh Token 사용 시 Client ID와 Client Secret이 모두 필요합니다.",
                ));
            }
            let target_desc = match &drive_id {
                Some(did) => format!("Google 공유 드라이브 ({did})"),
                None => String::from("Google 내 드라이브 (My Drive)"),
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
                share_tag: sanitize_share_tag(&prof.name),
                target_desc,
            })
        }
        ProfileBackendKind::OneDrive => {
            let access_token = prof.decrypt_secret()?;
            let refresh_token = prof.decrypt_oauth_refresh_token()?;
            let client_secret = prof.decrypt_oauth_client_secret()?;
            let client_id = {
                let cid = prof.cloud_client_id.trim();
                if cid.is_empty() { None } else { Some(cid.to_string()) }
            };

            if access_token.is_none() && refresh_token.is_none() {
                return Err(String::from(
                    "OneDrive OAuth2 Access Token 또는 Refresh Token(+ Client ID)을 입력해 주세요.",
                ));
            }
            if refresh_token.is_some() && client_id.is_none() {
                return Err(String::from(
                    "OneDrive Refresh Token 사용 시 Client ID가 필요합니다.",
                ));
            }
            let config = CloudConfig::new(CloudProvider::OneDrive {
                access_token,
                refresh_token,
                client_id,
                client_secret,
            })
            .with_root(remote_root);
            Ok(PreparedCloudProfile {
                config,
                display_name: "OneDrive",
                fs_name: "VeloOneDrive",
                share_tag: sanitize_share_tag(&prof.name),
                target_desc: String::from("Microsoft OneDrive (Graph API)"),
            })
        }
        ProfileBackendKind::Sftp
        | ProfileBackendKind::Ftp
        | ProfileBackendKind::Smb
        | ProfileBackendKind::Nfs
        | ProfileBackendKind::HttpDir
        | ProfileBackendKind::LocalFolder => {
            Err(String::from("internal: unexpected non-cloud backend kind"))
        }
    }
}

fn build_sftp_config_for_profile(
    prof: &DriveProfile,
    remote_root: &str,
) -> Result<(SftpConfig, String), String> {
    let host_str = prof.sftp_host.trim();
    let user_str = prof.sftp_user.trim();
    if host_str.is_empty() || user_str.is_empty() {
        return Err(String::from("SFTP 호스트와 사용자 계정을 입력해 주세요."));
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
            let pw = secret_opt.ok_or_else(|| String::from("SFTP 비밀번호를 입력해 주세요."))?;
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
                    return Err(String::from(
                        "'키 입력...' 버튼을 눌러 SSH 개인키(PEM/OpenSSH) 전문을 붙여넣어 주세요.",
                    ));
                }
            } else {
                return Err(String::from(
                    "'키 입력...' 버튼을 눌러 SSH 개인키(PEM/OpenSSH) 전문을 붙여넣어 주세요.",
                ));
            }
        }
        SftpAuthKind::PrivateKeyFile => {
            if !effective_key_path.is_empty() {
                if effective_key_path.starts_with("-----BEGIN ") {
                    return Err(String::from(
                        "개인키 텍스트는 '인증 방식 -> SSH 개인키 직접 입력'을 선택한 뒤 '키 입력...' 버튼에 붙여넣어 주세요.",
                    ));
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
                return Err(String::from(
                    "SSH 개인키 파일을 선택하거나, 비밀번호 접속이면 '인증 방식'을 '비밀번호'로 바꾸고 비밀번호를 입력해 주세요.",
                ));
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
                return Err(String::from("고정할 서버 SHA256 지문을 입력해 주세요."));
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
    let started = std::time::Instant::now();
    let remote_root = if prof.remote_root.trim().is_empty() {
        "/"
    } else {
        prof.remote_root.trim()
    };

    match prof.backend_kind {
        ProfileBackendKind::Sftp => {
            let (sftp_cfg, _) = build_sftp_config_for_profile(prof, remote_root)?;
            // Skip background Data TCP pre-warm since we drop the test session immediately.
            let backend = SftpBackend::connect(sftp_cfg.with_prewarm_data_session(false))
                .map_err(|e| format!("SFTP 연결/인증 실패: {e}"))?;
            let root_md = backend
                .stat("/")
                .map_err(|e| format!("원격 루트 경로('{remote_root}') 확인 실패: {e}"))?;
            if !root_md.is_dir() {
                return Err(format!(
                    "지정한 원격 루트 경로('{remote_root}')가 폴더(디렉터리)가 아니라 파일입니다."
                ));
            }
            let _ = backend.space_info();
            let cipher = backend
                .negotiated_cipher()
                .unwrap_or_else(|| String::from("알 수 없음"));
            let ms = started.elapsed().as_millis();
            drop(backend);

            Ok(ConnectionTestReport {
                status_bar_summary: format!(
                    " [연결 테스트 성공] SFTP 협상 암호: {cipher}, 원격 경로 확인됨 ({ms} ms)"
                ),
                dialog_body: format!(
                    "연결 성공! (협상 암호: {cipher}, 원격 경로 확인됨)\n\n\
                     • 대상 서버: {}:{}\n\
                     • 원격 루트: {remote_root}\n\
                     • 응답 시간: {ms} ms",
                    prof.sftp_host.trim(),
                    prof.sftp_port.max(1)
                ),
            })
        }
        ProfileBackendKind::WebDav
        | ProfileBackendKind::S3
        | ProfileBackendKind::GoogleDrive
        | ProfileBackendKind::OneDrive => {
            let spec = build_cloud_config_for_profile(prof, remote_root)?;
            let backend = CloudBackend::connect(spec.config)
                .map_err(|e| format!("{} 연결/인증 실패: {e}", spec.display_name))?;
            let root_md = backend
                .stat("/")
                .map_err(|e| format!("원격 루트 경로('{remote_root}') 확인 실패: {e}"))?;
            if !root_md.is_dir() {
                return Err(format!(
                    "지정한 원격 루트 경로('{remote_root}')가 폴더(디렉터리)가 아니라 파일입니다."
                ));
            }
            let _ = backend.space_info();
            let ms = started.elapsed().as_millis();
            drop(backend);

            Ok(ConnectionTestReport {
                status_bar_summary: format!(
                    " [연결 테스트 성공] {} 인증 및 원격 경로 확인됨 ({ms} ms)",
                    spec.display_name
                ),
                dialog_body: format!(
                    "연결 성공! ({} 인증 및 원격 경로 확인됨)\n\n\
                     • 대상: {}\n\
                     • 원격 루트: {remote_root}\n\
                     • 응답 시간: {ms} ms",
                    spec.display_name, spec.target_desc
                ),
            })
        }
        ProfileBackendKind::Ftp => {
            let (ftp_cfg, _) = build_ftp_config_for_profile(prof, remote_root)?;
            let sec_label = match prof.ftp_security {
                FtpSecurityKind::ExplicitTls => "FTPES (Explicit TLS)",
                FtpSecurityKind::ImplicitTls => "FTPS (Implicit TLS)",
                FtpSecurityKind::Plain => "FTP (평문)",
            };
            let backend = FtpBackend::connect(ftp_cfg)
                .map_err(|e| format!("FTP/FTPS 연결/인증 실패: {e}"))?;
            let root_md = backend
                .stat("/")
                .map_err(|e| format!("원격 루트 경로('{remote_root}') 확인 실패: {e}"))?;
            if !root_md.is_dir() {
                return Err(String::from("지정한 원격 경로가 디렉터리가 아닙니다."));
            }
            let tls_fp = backend
                .peer_tls_sha256()
                .map(|fp| format!(", TLS: {fp}"))
                .unwrap_or_default();
            let ms = started.elapsed().as_millis();
            drop(backend);
            Ok(ConnectionTestReport {
                status_bar_summary: format!(
                    " [연결 테스트 성공] {sec_label} 인증 및 원격 경로 확인됨 ({ms} ms){tls_fp}"
                ),
                dialog_body: format!(
                    "연결 성공! ({sec_label} 인증 및 원격 경로 확인됨)\n\n\
                     • 대상 서버: {}:{}\n\
                     • 원격 루트: {remote_root}\n\
                     • 응답 시간: {ms} ms",
                    prof.ftp_host.trim(),
                    prof.ftp_port.max(1)
                ),
            })
        }
        ProfileBackendKind::Smb => {
            let (smb_cfg, _) = build_smb_config_for_profile(prof, remote_root)?;
            let backend = SmbBackend::connect(smb_cfg)
                .map_err(|e| format!("SMB 연결/인증 실패: {e}"))?;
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
            let _ = backend.space_info();
            let ms = started.elapsed().as_millis();
            drop(backend);
            Ok(ConnectionTestReport {
                status_bar_summary: format!(
                    " [연결 테스트 성공] {dialect} NTLMv2 서명 인증 및 공유 확인됨 ({ms} ms)"
                ),
                dialog_body: format!(
                    "연결 성공! ({dialect} NTLMv2 인증 및 공유 확인됨)\n\n\
                     • 대상 공유: \\\\{}:{}\\{}\n\
                     • 하위 경로: {remote_root}\n\
                     • 응답 시간: {ms} ms",
                    prof.smb_host.trim(),
                    prof.smb_port.max(1),
                    prof.smb_share.trim()
                ),
            })
        }
        ProfileBackendKind::Nfs => {
            let (nfs_cfg, _) = build_nfs_config_for_profile(prof, remote_root)?;
            let backend = NfsBackend::connect(nfs_cfg)
                .map_err(|e| format!("NFSv3 연결/마운트 실패: {e}"))?;
            let _ = backend.space_info();
            let ms = started.elapsed().as_millis();
            drop(backend);
            Ok(ConnectionTestReport {
                status_bar_summary: format!(
                    " [연결 테스트 성공] NFSv3 익스포트('{remote_root}') 마운트 확인됨 ({ms} ms)"
                ),
                dialog_body: format!(
                    "연결 성공! (NFSv3 익스포트 접근 확인됨)\n\n\
                     • 대상 서버: {}:{}\n\
                     • 익스포트: {remote_root} (UID {} / GID {})\n\
                     • 응답 시간: {ms} ms",
                    prof.nfs_host.trim(),
                    prof.nfs_port.max(1),
                    prof.nfs_uid,
                    prof.nfs_gid
                ),
            })
        }
        ProfileBackendKind::HttpDir => {
            let (http_cfg, _) = build_http_dir_config_for_profile(prof, remote_root)?;
            let backend = HttpDirBackend::connect(http_cfg)
                .map_err(|e| format!("HTTP 웹 폴더 연결 실패: {e}"))?;
            let entries = backend
                .list_dir("/")
                .map_err(|e| format!("HTTP 디렉터리 목록 파싱 실패: {e}"))?;
            let ms = started.elapsed().as_millis();
            drop(backend);
            Ok(ConnectionTestReport {
                status_bar_summary: format!(
                    " [연결 테스트 성공] HTTP 웹 폴더 항목 {}개 확인됨 (읽기 전용, {ms} ms)",
                    entries.len()
                ),
                dialog_body: format!(
                    "연결 성공! (HTTP 웹 폴더 항목 {}개 확인됨)\n\n\
                     • 대상 URL: {}\n\
                     • 응답 시간: {ms} ms",
                    entries.len(),
                    prof.http_endpoint.trim()
                ),
            })
        }
        ProfileBackendKind::LocalFolder => {
            let path_str = clean_user_path(&prof.local_backing_path);
            if path_str.is_empty() {
                return Err(String::from("로컬 원본 폴더 경로를 입력해 주세요."));
            }
            let p = std::path::Path::new(path_str);
            if !p.exists() {
                return Err(format!("지정한 로컬 원본 폴더가 존재하지 않습니다: '{path_str}'"));
            }
            if !p.is_dir() {
                return Err(format!("지정한 로컬 경로가 폴더(디렉터리)가 아닙니다: '{path_str}'"));
            }
            let strategy = if prof.local_staged_mode {
                WriteStrategy::StageAndUpload
            } else {
                WriteStrategy::DirectRandomWrite
            };
            let backend = LocalBackend::new(path_str, strategy)
                .map_err(|e| format!("로컬 폴더 접근 실패: {e}"))?;
            let root_md = backend
                .stat("/")
                .map_err(|e| format!("로컬 폴더 상태 확인 실패: {e}"))?;
            if !root_md.is_dir() {
                return Err(String::from("지정한 로컬 경로가 폴더(디렉터리)가 아닙니다."));
            }
            let _ = backend.space_info();
            let ms = started.elapsed().as_millis();

            Ok(ConnectionTestReport {
                status_bar_summary: format!(
                    " [연결 테스트 성공] 로컬 원본 폴더 확인됨 ({ms} ms)"
                ),
                dialog_body: format!(
                    "연결 성공! (로컬 원본 폴더 접근 확인됨)\n\n\
                     • 원본 폴더: {path_str}\n\
                     • 응답 시간: {ms} ms"
                ),
            })
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_profile_connection_verifies_local_folder_and_rejects_missing_paths() {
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

        let ok_report = test_profile_connection(&prof).expect("valid local folder test succeeds");
        assert!(ok_report.dialog_body.contains("연결 성공!"));

        prof.local_backing_path = tmp.join("__missing_subdir__").to_string_lossy().into_owned();
        assert!(
            test_profile_connection(&prof).is_err(),
            "nonexistent local backing folder must fail connection test"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
