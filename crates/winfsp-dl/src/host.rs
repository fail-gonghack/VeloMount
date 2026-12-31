// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Safe `FileSystemHost` lifecycle manager for mounting and unmounting WinFsp volumes.

use core::ffi::c_void;
use std::ffi::OsString;
use std::fmt;
use std::os::windows::ffi::OsStringExt;

use crate::abi::{
    FSP_FILE_SYSTEM, FSP_FSCTL_DISK_DEVICE_NAME, FSP_FSCTL_NET_DEVICE_NAME,
    FSP_FSCTL_VOLUME_FSNAME_LEN, FSP_FSCTL_VOLUME_PARAMS, FSP_FSCTL_VOLUME_PREFIX_LEN,
    FSP_VOL1_SECURITY_TIMEOUT_VALID, FSP_VOL1_VOLUME_INFO_TIMEOUT_VALID,
    FSP_VOL_CASE_PRESERVED_NAMES, FSP_VOL_CASE_SENSITIVE_SEARCH, FSP_VOL_FLUSH_AND_PURGE_ON_CLEANUP,
    FSP_VOL_PASS_QUERY_DIRECTORY_FILE_NAME, FSP_VOL_POST_CLEANUP_WHEN_MODIFIED_ONLY,
    FSP_VOL_READ_ONLY_VOLUME, FSP_VOL_UM_FILE_CONTEXT_IS_USER_CONTEXT2, FSP_VOL_UNICODE_ON_DISK,
};
use crate::bridge::{build_interface, HostContext};
use crate::fs::FileSystem;
use crate::loader::{winfsp_api, LoadError, WinFspApi};
use crate::status::NtStatus;
use crate::win32::now_filetime;

/// Selects whether WinFsp exposes the volume as a local disk (`WinFsp.Disk`)
/// or a network drive (`WinFsp.Net` with `\\server\share` UNC prefix).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MountMode {
    /// Local disk device (`WinFsp.Disk`).
    Disk,
    /// Network drive device (`WinFsp.Net`) shown under Network Locations in Explorer.
    Network { server: String, share: String },
}

/// Configuration builder for `FileSystemHost`.
#[derive(Clone, Debug)]
pub struct MountOptions {
    pub mode: MountMode,
    pub file_system_name: String,
    pub sector_size: u16,
    pub sectors_per_allocation_unit: u16,
    pub max_component_length: u16,
    pub volume_serial_number: u32,
    pub file_info_timeout_ms: u32,
    /// Optional WinFsp V1 kernel `GetVolumeInfo` cache TTL override (default: `Some(5000)` ms).
    pub volume_info_timeout_ms: Option<u32>,
    /// Optional WinFsp V1 kernel `GetSecurity` / `GetSecurityByName` cache TTL override (default: `Some(10000)` ms).
    pub security_timeout_ms: Option<u32>,
    pub irp_timeout_ms: u32,
    pub irp_capacity: u32,
    pub case_sensitive: bool,
    pub read_only: bool,
    pub post_cleanup_when_modified_only: bool,
    pub flush_and_purge_on_cleanup: bool,
    /// Number of WinFsp dispatcher threads (`0` lets WinFsp pick the CPU-optimal default).
    pub dispatcher_threads: u32,
}

impl Default for MountOptions {
    fn default() -> Self {
        Self {
            mode: MountMode::Disk,
            file_system_name: String::from("VeloFS"),
            sector_size: 4096,
            sectors_per_allocation_unit: 1,
            max_component_length: 255,
            volume_serial_number: 0x5645_4C4F, // "VELO"
            file_info_timeout_ms: 1000,
            volume_info_timeout_ms: Some(5_000),
            security_timeout_ms: Some(10_000),
            irp_timeout_ms: 0,
            irp_capacity: 0,
            case_sensitive: false,
            read_only: false,
            post_cleanup_when_modified_only: false,
            flush_and_purge_on_cleanup: false,
            dispatcher_threads: 0,
        }
    }
}

impl MountOptions {
    /// Creates default `WinFsp.Disk` mount options.
    pub fn disk() -> Self {
        Self::default()
    }

    /// Creates `WinFsp.Net` network drive mount options (`\\server\share`).
    pub fn network(server: impl Into<String>, share: impl Into<String>) -> Self {
        Self {
            mode: MountMode::Network {
                server: server.into(),
                share: share.into(),
            },
            ..Self::default()
        }
    }

    pub fn with_file_system_name(mut self, name: impl Into<String>) -> Self {
        self.file_system_name = name.into();
        self
    }

    pub fn with_file_info_timeout_ms(mut self, timeout_ms: u32) -> Self {
        self.file_info_timeout_ms = timeout_ms;
        if timeout_ms == 0 {
            self.volume_info_timeout_ms = None;
            self.security_timeout_ms = None;
        }
        self
    }

    pub fn with_volume_info_timeout_ms(mut self, timeout_ms: u32) -> Self {
        self.volume_info_timeout_ms = Some(timeout_ms);
        self
    }

    pub fn with_security_timeout_ms(mut self, timeout_ms: u32) -> Self {
        self.security_timeout_ms = Some(timeout_ms);
        self
    }

    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    pub fn with_dispatcher_threads(mut self, threads: u32) -> Self {
        self.dispatcher_threads = threads;
        self
    }

    pub fn with_volume_serial_number(mut self, serial: u32) -> Self {
        self.volume_serial_number = serial;
        self
    }
}

/// Errors produced when creating, mounting, or starting a `FileSystemHost`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostError {
    /// Failed to locate or dynamically load the WinFsp DLL.
    Load(LoadError),
    /// Invalid UNC prefix or mount point parameter.
    InvalidConfig(&'static str),
    /// WinFsp returned a failure `NTSTATUS` during lifecycle setup.
    Fsp {
        step: &'static str,
        status: NtStatus,
    },
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Load(e) => write!(f, "{e}"),
            Self::InvalidConfig(msg) => write!(f, "invalid WinFsp mount configuration: {msg}"),
            Self::Fsp { step, status } => write!(f, "{step} failed with {status}"),
        }
    }
}

impl std::error::Error for HostError {}

/// Owns a live `FSP_FILE_SYSTEM` instance, its pinned callback context, and its mount lifecycle.
///
/// Dropping `FileSystemHost` cleanly stops the dispatcher, removes the mount point,
/// deletes the native `FSP_FILE_SYSTEM`, and finally drops the Rust `FS` implementation.
pub struct FileSystemHost<FS: FileSystem> {
    api: &'static WinFspApi,
    raw_fs: *mut FSP_FILE_SYSTEM,
    host_ctx: *mut HostContext<FS>,
    dispatcher_threads: u32,
    mounted_at: Option<String>,
    dispatcher_running: bool,
}

// SAFETY: `FileSystemHost` coordinates lifecycle operations through `&mut self` while `FS: Send + Sync`.
unsafe impl<FS: FileSystem> Send for FileSystemHost<FS> {}
unsafe impl<FS: FileSystem> Sync for FileSystemHost<FS> {}

impl<FS: FileSystem> FileSystemHost<FS> {
    /// Creates and initializes a new unmounted `FileSystemHost` around `fs`.
    pub fn new(fs: FS, options: MountOptions) -> Result<Self, HostError> {
        let api = winfsp_api().map_err(HostError::Load)?;

        let mut params = FSP_FSCTL_VOLUME_PARAMS {
            sector_size: options.sector_size.max(512),
            sectors_per_allocation_unit: options.sectors_per_allocation_unit.max(1),
            max_component_length: options.max_component_length.clamp(1, 255),
            volume_creation_time: now_filetime(),
            volume_serial_number: options.volume_serial_number,
            irp_timeout: options.irp_timeout_ms,
            irp_capacity: options.irp_capacity,
            file_info_timeout: options.file_info_timeout_ms,
            ..FSP_FSCTL_VOLUME_PARAMS::default()
        };

        let mut flags0 = FSP_VOL_CASE_PRESERVED_NAMES
            | FSP_VOL_UNICODE_ON_DISK
            | FSP_VOL_UM_FILE_CONTEXT_IS_USER_CONTEXT2;

        if options.case_sensitive {
            flags0 |= FSP_VOL_CASE_SENSITIVE_SEARCH;
        }
        if options.read_only {
            flags0 |= FSP_VOL_READ_ONLY_VOLUME;
        }
        if options.post_cleanup_when_modified_only {
            flags0 |= FSP_VOL_POST_CLEANUP_WHEN_MODIFIED_ONLY;
        }
        if options.flush_and_purge_on_cleanup {
            flags0 |= FSP_VOL_FLUSH_AND_PURGE_ON_CLEANUP;
        }
        if FS::SUPPORTS_GET_DIR_INFO_BY_NAME {
            flags0 |= FSP_VOL_PASS_QUERY_DIRECTORY_FILE_NAME;
        }
        params.flags0 = flags0;

        let mut flags1 = 0u32;
        if let Some(vol_ttl) = options.volume_info_timeout_ms {
            flags1 |= FSP_VOL1_VOLUME_INFO_TIMEOUT_VALID;
            params.volume_info_timeout = vol_ttl;
        }
        if let Some(sec_ttl) = options.security_timeout_ms {
            flags1 |= FSP_VOL1_SECURITY_TIMEOUT_VALID;
            params.security_timeout = sec_ttl;
        }
        params.flags1 = flags1;

        copy_wide_truncated(&options.file_system_name, &mut params.file_system_name[..FSP_FSCTL_VOLUME_FSNAME_LEN - 1]);

        let device_name: &[u16] = match &options.mode {
            MountMode::Disk => FSP_FSCTL_DISK_DEVICE_NAME,
            MountMode::Network { server, share } => {
                let clean_srv = server.trim_matches('\\').trim();
                let clean_shr = share.trim_matches('\\').trim();
                if clean_srv.is_empty() || clean_shr.is_empty() {
                    return Err(HostError::InvalidConfig(
                        "network mode requires non-empty server and share names",
                    ));
                }
                // WinFsp expects `\server\share` (single leading backslash) in VolumeParams.Prefix.
                let prefix_str = format!("\\{clean_srv}\\{clean_shr}");
                let utf16: Vec<u16> = prefix_str.encode_utf16().collect();
                if utf16.len() >= FSP_FSCTL_VOLUME_PREFIX_LEN {
                    return Err(HostError::InvalidConfig(
                        "network UNC prefix exceeds 191 UTF-16 characters",
                    ));
                }
                params.prefix[..utf16.len()].copy_from_slice(&utf16);
                FSP_FSCTL_NET_DEVICE_NAME
            }
        };

        let host_ctx = Box::into_raw(Box::new(HostContext {
            fs,
            interface: build_interface::<FS>(),
        }));

        let mut raw_fs: *mut FSP_FILE_SYSTEM = core::ptr::null_mut();
        let create_status = NtStatus(unsafe {
            (api.create)(
                device_name.as_ptr(),
                &params,
                &(*host_ctx).interface,
                &mut raw_fs,
            )
        });

        if create_status.is_error() || raw_fs.is_null() {
            unsafe {
                drop(Box::from_raw(host_ctx));
            }
            return Err(HostError::Fsp {
                step: "FspFileSystemCreate",
                status: if create_status.is_error() {
                    create_status
                } else {
                    NtStatus::INTERNAL_ERROR
                },
            });
        }

        unsafe {
            (*raw_fs).user_context = host_ctx as *mut c_void;
        }

        Ok(Self {
            api,
            raw_fs,
            host_ctx,
            dispatcher_threads: options.dispatcher_threads,
            mounted_at: None,
            dispatcher_running: false,
        })
    }

    /// Mounts the volume at `mount_point` (e.g. `Some("X:")`, `Some(r"C:\mnt\velo")`,
    /// or `None` / `Some("*")` to automatically assign a free drive letter) and starts
    /// the WinFsp request dispatcher threads.
    ///
    /// Returns the actual resolved mount point string (such as `"Z:"`).
    pub fn mount(&mut self, mount_point: Option<&str>) -> Result<String, HostError> {
        if self.dispatcher_running {
            return Err(HostError::InvalidConfig("FileSystemHost is already mounted"));
        }

        let wide_mp: Option<Vec<u16>> = match mount_point {
            None | Some("") | Some("*") => None,
            Some(mp) => Some(mp.encode_utf16().chain(core::iter::once(0)).collect()),
        };
        let mp_ptr = wide_mp.as_ref().map_or(core::ptr::null(), |v| v.as_ptr());

        let set_mp_status = NtStatus(unsafe {
            (self.api.set_mount_point_ex)(self.raw_fs, mp_ptr, core::ptr::null_mut())
        });
        if set_mp_status.is_error() {
            return Err(HostError::Fsp {
                step: "FspFileSystemSetMountPointEx",
                status: set_mp_status,
            });
        }

        let start_status = NtStatus(unsafe {
            (self.api.start_dispatcher)(self.raw_fs, self.dispatcher_threads)
        });
        if start_status.is_error() {
            unsafe {
                (self.api.remove_mount_point)(self.raw_fs);
            }
            return Err(HostError::Fsp {
                step: "FspFileSystemStartDispatcher",
                status: start_status,
            });
        }

        self.dispatcher_running = true;
        let actual_mp = self.query_actual_mount_point().unwrap_or_else(|| {
            mount_point.unwrap_or("*").to_string()
        });
        self.mounted_at = Some(actual_mp.clone());
        Ok(actual_mp)
    }

    fn query_actual_mount_point(&self) -> Option<String> {
        let ptr = unsafe { (self.api.mount_point_f)(self.raw_fs) };
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
        Some(OsString::from_wide(slice).to_string_lossy().into_owned())
    }

    /// Returns the active mount point (e.g. `"X:"`) if currently mounted.
    #[inline]
    pub fn mount_point(&self) -> Option<&str> {
        self.mounted_at.as_deref()
    }

    /// Borrows the underlying Rust `FileSystem` instance.
    #[inline]
    pub fn fs(&self) -> &FS {
        unsafe { &(*self.host_ctx).fs }
    }

    /// Cleanly removes the mount point and stops all WinFsp dispatcher threads.
    /// Safe to call multiple times.
    pub fn unmount(&mut self) {
        if self.mounted_at.take().is_some() {
            unsafe {
                (self.api.remove_mount_point)(self.raw_fs);
            }
        }
        if self.dispatcher_running {
            unsafe {
                (self.api.stop_dispatcher)(self.raw_fs);
            }
            self.dispatcher_running = false;
        }
    }
}

impl<FS: FileSystem> Drop for FileSystemHost<FS> {
    fn drop(&mut self) {
        // Strict teardown ordering preventing Use-After-Free:
        // 1. Remove mount point and stop all WinFsp dispatcher worker threads.
        self.unmount();
        // 2. Destroy the native FSP_FILE_SYSTEM instance.
        if !self.raw_fs.is_null() {
            unsafe {
                (self.api.delete)(self.raw_fs);
            }
            self.raw_fs = core::ptr::null_mut();
        }
        // 3. Reclaim the pinned Rust HostContext<FS>.
        if !self.host_ctx.is_null() {
            unsafe {
                drop(Box::from_raw(self.host_ctx));
            }
            self.host_ctx = core::ptr::null_mut();
        }
    }
}

fn copy_wide_truncated(src: &str, dst: &mut [u16]) {
    for (slot, unit) in dst.iter_mut().zip(src.encode_utf16()) {
        *slot = unit;
    }
}
