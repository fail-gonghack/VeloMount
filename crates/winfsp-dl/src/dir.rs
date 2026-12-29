// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Safe variable-length directory entry builder and RAII `DirBuffer` wrapper.

use core::cell::UnsafeCell;
use core::ffi::c_void;

use crate::abi::{DirInfoBuf, FSP_FSCTL_FILE_INFO, NTSTATUS};
use crate::loader::{winfsp_api, WinFspApi};
use crate::path::FspPath;
use crate::status::{FspResult, NtStatus};

/// Case-preserved single directory entry returned by `FileSystem::get_dir_info_by_name`
/// or pushed into a `DirBufferWriter`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    name_utf16: Vec<u16>,
    pub file_info: FSP_FSCTL_FILE_INFO,
}

impl DirEntry {
    /// Creates a directory entry from a UTF-8 filename and `FileInfo`.
    pub fn new(name: &str, file_info: FSP_FSCTL_FILE_INFO) -> Self {
        Self {
            name_utf16: name.encode_utf16().collect(),
            file_info,
        }
    }

    /// Creates a directory entry directly from UTF-16 code units (excluding null terminator).
    pub fn from_utf16(name_utf16: Vec<u16>, file_info: FSP_FSCTL_FILE_INFO) -> Self {
        Self {
            name_utf16,
            file_info,
        }
    }

    /// Returns the entry's filename as UTF-16 code units (without null terminator).
    #[inline]
    pub fn name_utf16(&self) -> &[u16] {
        &self.name_utf16
    }
}

/// Thread-safe RAII wrapper over WinFsp's native SRWLock-protected directory buffer.
///
/// Embed `DirBuffer` inside `FileSystem::FileContext` for open directory handles; when the
/// `FileContext` is dropped on `Close`, `DirBuffer::drop` automatically frees any native
/// buffer via `FspFileSystemDeleteDirectoryBuffer`.
pub struct DirBuffer {
    raw: UnsafeCell<*mut c_void>,
}

// SAFETY: WinFsp's `AcquireDirectoryBufferEx` / `ReleaseDirectoryBuffer` / `ReadDirectoryBuffer`
// synchronize concurrent access on the `PVOID DirBuffer` slot using an internal SRWLock, and
// `DeleteDirectoryBuffer` only runs in `&mut self` (`Drop`) after all handle operations finish.
unsafe impl Send for DirBuffer {}
unsafe impl Sync for DirBuffer {}

impl Default for DirBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl DirBuffer {
    /// Creates an empty, unallocated `DirBuffer`.
    #[inline]
    pub const fn new() -> Self {
        Self {
            raw: UnsafeCell::new(core::ptr::null_mut()),
        }
    }

    /// Serves a `ReadDirectory` callback using WinFsp's cached directory buffer protocol:
    /// - When `req.marker().is_none()` (or the buffer has not been filled yet), acquires the
    ///   directory buffer lock and invokes `fill_fn` once to populate all entries.
    /// - Copies the requested page starting after `req.marker()` into the kernel buffer and
    ///   returns the number of bytes transferred.
    pub fn serve<F>(&self, req: &mut DirReadRequest<'_>, fill_fn: F) -> FspResult<u32>
    where
        F: FnOnce(&mut DirBufferWriter) -> FspResult<()>,
    {
        let api = winfsp_api().map_err(|_| NtStatus::INTERNAL_ERROR)?;
        let reset = u8::from(req.raw_marker.is_null());
        let mut status: NTSTATUS = NtStatus::SUCCESS.0;

        let acquired = unsafe {
            (api.acquire_directory_buffer_ex)(self.raw.get(), reset, 0, &mut status) != 0
        };

        if acquired {
            struct ReleaseGuard {
                slot: *mut *mut c_void,
                api: &'static WinFspApi,
            }
            impl Drop for ReleaseGuard {
                fn drop(&mut self) {
                    unsafe {
                        (self.api.release_directory_buffer)(self.slot);
                    }
                }
            }
            let _release_guard = ReleaseGuard {
                slot: self.raw.get(),
                api,
            };

            let mut writer = DirBufferWriter {
                slot: self.raw.get(),
                api,
                scratch: DirInfoBuf::<256>::default(),
            };
            fill_fn(&mut writer)?;
        }

        NtStatus(status).into_result()?;

        let mut bytes_transferred: u32 = 0;
        unsafe {
            (api.read_directory_buffer)(
                self.raw.get(),
                req.raw_marker,
                req.raw_buffer,
                req.buffer_length,
                &mut bytes_transferred,
            );
        }
        Ok(bytes_transferred)
    }
}

impl Drop for DirBuffer {
    fn drop(&mut self) {
        let slot = self.raw.get();
        if !unsafe { *slot }.is_null() {
            if let Ok(api) = winfsp_api() {
                unsafe {
                    (api.delete_directory_buffer)(slot);
                }
            }
        }
    }
}

/// Safe entry writer passed to `DirBuffer::serve`'s `fill_fn` closure.
pub struct DirBufferWriter {
    slot: *mut *mut c_void,
    api: &'static WinFspApi,
    scratch: DirInfoBuf<256>,
}

impl DirBufferWriter {
    /// Appends a UTF-16 named entry to the directory buffer.
    ///
    /// Returns `Ok(true)` if more entries can be added, `Ok(false)` if the buffer indicated stop,
    /// or `Err(NtStatus)` on error or invalid name length (> 256 UTF-16 units).
    pub fn push_u16(&mut self, name_utf16: &[u16], info: &FSP_FSCTL_FILE_INFO) -> FspResult<bool> {
        let hdr = self
            .scratch
            .write_entry(name_utf16, info)
            .ok_or(NtStatus::OBJECT_NAME_INVALID)?;
        let mut status: NTSTATUS = NtStatus::SUCCESS.0;
        let cont = unsafe { (self.api.fill_directory_buffer)(self.slot, hdr, &mut status) != 0 };
        NtStatus(status).into_result()?;
        Ok(cont)
    }

    /// Appends a UTF-8 `&str` named entry to the directory buffer without heap allocation
    /// or intermediate stack copy for names up to 256 UTF-16 code units.
    pub fn push_str(&mut self, name: &str, info: &FSP_FSCTL_FILE_INFO) -> FspResult<bool> {
        let hdr = self
            .scratch
            .write_entry_str(name, info)
            .ok_or(NtStatus::OBJECT_NAME_INVALID)?;
        let mut status: NTSTATUS = NtStatus::SUCCESS.0;
        let cont = unsafe { (self.api.fill_directory_buffer)(self.slot, hdr, &mut status) != 0 };
        NtStatus(status).into_result()?;
        Ok(cont)
    }

    /// Appends a pre-built `DirEntry` to the directory buffer.
    pub fn push_entry(&mut self, entry: &DirEntry) -> FspResult<bool> {
        self.push_u16(entry.name_utf16(), &entry.file_info)
    }
}

/// Safe request context passed into `FileSystem::read_directory`.
pub struct DirReadRequest<'a> {
    pattern: Option<FspPath<'a>>,
    marker: Option<FspPath<'a>>,
    pub(crate) raw_marker: *const u16,
    pub(crate) raw_buffer: *mut c_void,
    pub(crate) buffer_length: u32,
}

impl<'a> DirReadRequest<'a> {
    pub(crate) fn new(
        pattern: Option<FspPath<'a>>,
        marker: Option<FspPath<'a>>,
        raw_marker: *const u16,
        raw_buffer: *mut c_void,
        buffer_length: u32,
    ) -> Self {
        Self {
            pattern,
            marker,
            raw_marker,
            raw_buffer,
            buffer_length,
        }
    }

    /// Optional search pattern if `PassQueryDirectoryPattern` is enabled.
    #[inline]
    pub const fn pattern(&self) -> Option<FspPath<'a>> {
        self.pattern
    }

    /// Continuation marker (the last filename returned in the previous `ReadDirectory` call),
    /// or `None` when starting from the beginning of the directory.
    #[inline]
    pub const fn marker(&self) -> Option<FspPath<'a>> {
        self.marker
    }
}
