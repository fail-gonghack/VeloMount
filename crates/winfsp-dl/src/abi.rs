// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Clean-room `#[repr(C)]` ABI definitions for the WinFsp Native API.
//!
//! Layout sizes and field offsets are verified by compile-time assertions and unit tests.

#![allow(non_camel_case_types)]

use core::ffi::c_void;
use core::mem::{align_of, offset_of, size_of};

pub type NTSTATUS = i32;
pub type BOOLEAN = u8;

/// Default 8-byte buffer alignment required by WinFsp FSCTL buffers.
pub const FSP_FSCTL_DEFAULT_ALIGNMENT: usize = 8;

/// Maximum UTF-16 code units in `FSP_FSCTL_VOLUME_PARAMS::prefix` (384 bytes).
pub const FSP_FSCTL_VOLUME_PREFIX_LEN: usize = 192;

/// Maximum UTF-16 code units in `FSP_FSCTL_VOLUME_PARAMS::file_system_name` (32 bytes).
pub const FSP_FSCTL_VOLUME_FSNAME_LEN: usize = 16;

/// Maximum UTF-16 code units in `FSP_FSCTL_VOLUME_INFO::volume_label` (64 bytes).
pub const FSP_FSCTL_VOLUME_LABEL_LEN: usize = 32;

/// Null-terminated UTF-16 device name `"WinFsp.Disk\0"`.
pub const FSP_FSCTL_DISK_DEVICE_NAME: &[u16] = &[
    b'W' as u16,
    b'i' as u16,
    b'n' as u16,
    b'F' as u16,
    b's' as u16,
    b'p' as u16,
    b'.' as u16,
    b'D' as u16,
    b'i' as u16,
    b's' as u16,
    b'k' as u16,
    0,
];

/// Null-terminated UTF-16 device name `"WinFsp.Net\0"`.
pub const FSP_FSCTL_NET_DEVICE_NAME: &[u16] = &[
    b'W' as u16,
    b'i' as u16,
    b'n' as u16,
    b'F' as u16,
    b's' as u16,
    b'p' as u16,
    b'.' as u16,
    b'N' as u16,
    b'e' as u16,
    b't' as u16,
    0,
];

// ─── FSP_FSCTL_VOLUME_PARAMS::flags0 bitmasks (V0 bitfields) ─────────────────
pub const FSP_VOL_CASE_SENSITIVE_SEARCH: u32 = 1 << 0;
pub const FSP_VOL_CASE_PRESERVED_NAMES: u32 = 1 << 1;
pub const FSP_VOL_UNICODE_ON_DISK: u32 = 1 << 2;
pub const FSP_VOL_PERSISTENT_ACLS: u32 = 1 << 3;
pub const FSP_VOL_REPARSE_POINTS: u32 = 1 << 4;
pub const FSP_VOL_REPARSE_POINTS_ACCESS_CHECK: u32 = 1 << 5;
pub const FSP_VOL_NAMED_STREAMS: u32 = 1 << 6;
pub const FSP_VOL_HARD_LINKS: u32 = 1 << 7;
pub const FSP_VOL_EXTENDED_ATTRIBUTES: u32 = 1 << 8;
pub const FSP_VOL_READ_ONLY_VOLUME: u32 = 1 << 9;
pub const FSP_VOL_POST_CLEANUP_WHEN_MODIFIED_ONLY: u32 = 1 << 10;
pub const FSP_VOL_PASS_QUERY_DIRECTORY_PATTERN: u32 = 1 << 11;
pub const FSP_VOL_ALWAYS_USE_DOUBLE_BUFFERING: u32 = 1 << 12;
pub const FSP_VOL_PASS_QUERY_DIRECTORY_FILE_NAME: u32 = 1 << 13;
pub const FSP_VOL_FLUSH_AND_PURGE_ON_CLEANUP: u32 = 1 << 14;
pub const FSP_VOL_DEVICE_CONTROL: u32 = 1 << 15;
pub const FSP_VOL_UM_FILE_CONTEXT_IS_USER_CONTEXT2: u32 = 1 << 16;
pub const FSP_VOL_UM_FILE_CONTEXT_IS_FULL_CONTEXT: u32 = 1 << 17;

// ─── FSP_FSCTL_VOLUME_PARAMS::flags1 bitmasks (V1 bitfields) ─────────────────
pub const FSP_VOL1_VOLUME_INFO_TIMEOUT_VALID: u32 = 1 << 0;
pub const FSP_VOL1_DIR_INFO_TIMEOUT_VALID: u32 = 1 << 1;
pub const FSP_VOL1_SECURITY_TIMEOUT_VALID: u32 = 1 << 2;
pub const FSP_VOL1_STREAM_INFO_TIMEOUT_VALID: u32 = 1 << 3;
pub const FSP_VOL1_EA_TIMEOUT_VALID: u32 = 1 << 4;

/// Rounds `size` up to the nearest 8-byte boundary (`FSP_FSCTL_DEFAULT_ALIGNMENT`).
#[inline]
pub const fn align_up_8(size: usize) -> usize {
    (size + (FSP_FSCTL_DEFAULT_ALIGNMENT - 1)) & !(FSP_FSCTL_DEFAULT_ALIGNMENT - 1)
}

/// Volume configuration parameters passed to `FspFileSystemCreate` (504 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FSP_FSCTL_VOLUME_PARAMS {
    pub version: u16,
    pub sector_size: u16,
    pub sectors_per_allocation_unit: u16,
    pub max_component_length: u16,
    pub volume_creation_time: u64,
    pub volume_serial_number: u32,
    pub transact_timeout: u32,
    pub irp_timeout: u32,
    pub irp_capacity: u32,
    pub file_info_timeout: u32,
    pub flags0: u32,
    pub prefix: [u16; FSP_FSCTL_VOLUME_PREFIX_LEN],
    pub file_system_name: [u16; FSP_FSCTL_VOLUME_FSNAME_LEN],
    pub flags1: u32,
    pub volume_info_timeout: u32,
    pub dir_info_timeout: u32,
    pub security_timeout: u32,
    pub stream_info_timeout: u32,
    pub ea_timeout: u32,
    pub fsext_control_code: u32,
    pub reserved32: [u32; 1],
    pub reserved64: [u64; 2],
}

impl Default for FSP_FSCTL_VOLUME_PARAMS {
    fn default() -> Self {
        Self {
            version: size_of::<Self>() as u16,
            sector_size: 4096,
            sectors_per_allocation_unit: 1,
            max_component_length: 255,
            volume_creation_time: 0,
            volume_serial_number: 0,
            transact_timeout: 0,
            irp_timeout: 0,
            irp_capacity: 0,
            file_info_timeout: 0,
            flags0: 0,
            prefix: [0; FSP_FSCTL_VOLUME_PREFIX_LEN],
            file_system_name: [0; FSP_FSCTL_VOLUME_FSNAME_LEN],
            flags1: 0,
            volume_info_timeout: 0,
            dir_info_timeout: 0,
            security_timeout: 0,
            stream_info_timeout: 0,
            ea_timeout: 0,
            fsext_control_code: 0,
            reserved32: [0; 1],
            reserved64: [0; 2],
        }
    }
}

/// Volume space and label information returned by `GetVolumeInfo` (88 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FSP_FSCTL_VOLUME_INFO {
    pub total_size: u64,
    pub free_size: u64,
    /// Length of `volume_label` in **bytes** (not UTF-16 code units; max 64).
    pub volume_label_length: u16,
    pub volume_label: [u16; FSP_FSCTL_VOLUME_LABEL_LEN],
}

impl Default for FSP_FSCTL_VOLUME_INFO {
    fn default() -> Self {
        Self {
            total_size: 0,
            free_size: 0,
            volume_label_length: 0,
            volume_label: [0; FSP_FSCTL_VOLUME_LABEL_LEN],
        }
    }
}

/// File and directory metadata block (72 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FSP_FSCTL_FILE_INFO {
    pub file_attributes: u32,
    pub reparse_tag: u32,
    pub allocation_size: u64,
    pub file_size: u64,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub change_time: u64,
    pub index_number: u64,
    pub hard_links: u32,
    pub ea_size: u32,
}

/// Extended `FileInfo` wrapper used during `Create` and `Open` (88 bytes on 64-bit).
#[repr(C)]
pub struct FSP_FSCTL_OPEN_FILE_INFO {
    pub file_info: FSP_FSCTL_FILE_INFO,
    pub normalized_name: *mut u16,
    pub normalized_name_size: u16,
}

/// Directory enumeration entry header (104 bytes + flexible UTF-16 `file_name_buf` tail).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FSP_FSCTL_DIR_INFO {
    /// Total byte length of this entry: `104 + file_name_utf16_len * 2` (unpadded, without null).
    pub size: u16,
    pub file_info: FSP_FSCTL_FILE_INFO,
    /// Union storage (`NextOffset: u64` / `Padding: [u8; 24]`).
    pub padding: [u8; 24],
    /// Start of variable-length UTF-16 filename at byte offset 104.
    pub file_name_buf: [u16; 0],
}

impl Default for FSP_FSCTL_DIR_INFO {
    fn default() -> Self {
        Self {
            size: size_of::<Self>() as u16,
            file_info: FSP_FSCTL_FILE_INFO::default(),
            padding: [0; 24],
            file_name_buf: [],
        }
    }
}

/// Stack-allocated buffer pairing `FSP_FSCTL_DIR_INFO` immediately followed by `MAX_CHARS`
/// UTF-16 code units at offset 104 with zero heap allocation.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DirInfoBuf<const MAX_CHARS: usize = 256> {
    pub header: FSP_FSCTL_DIR_INFO,
    pub name_buf: [u16; MAX_CHARS],
}

impl<const MAX_CHARS: usize> Default for DirInfoBuf<MAX_CHARS> {
    fn default() -> Self {
        Self {
            header: FSP_FSCTL_DIR_INFO::default(),
            name_buf: [0; MAX_CHARS],
        }
    }
}

impl<const MAX_CHARS: usize> DirInfoBuf<MAX_CHARS> {
    /// Populates the contiguous `FSP_FSCTL_DIR_INFO` + UTF-16 filename buffer and returns
    /// a mutable reference to the header ready for `FspFileSystemAddDirInfo` / `FillDirectoryBuffer`.
    ///
    /// Returns `None` if `name_utf16.len() > MAX_CHARS` or exceeds `u16::MAX` bytes.
    pub fn write_entry(
        &mut self,
        name_utf16: &[u16],
        info: &FSP_FSCTL_FILE_INFO,
    ) -> Option<&mut FSP_FSCTL_DIR_INFO> {
        if name_utf16.len() > MAX_CHARS {
            return None;
        }
        let byte_size = size_of::<FSP_FSCTL_DIR_INFO>().checked_add(name_utf16.len() * 2)?;
        if byte_size > u16::MAX as usize {
            return None;
        }
        self.header.size = byte_size as u16;
        self.header.file_info = *info;
        self.header.padding = [0u8; 24];
        self.name_buf[..name_utf16.len()].copy_from_slice(name_utf16);
        Some(&mut self.header)
    }

    /// Directly UTF-16 encodes `name` into `self.name_buf` without an intermediate stack buffer
    /// zero-fill or duplicate `memcpy`. Returns `None` if encoded UTF-16 exceeds `MAX_CHARS`.
    pub fn write_entry_str(
        &mut self,
        name: &str,
        info: &FSP_FSCTL_FILE_INFO,
    ) -> Option<&mut FSP_FSCTL_DIR_INFO> {
        let mut len = 0usize;
        for unit in name.encode_utf16() {
            if len >= MAX_CHARS {
                return None;
            }
            self.name_buf[len] = unit;
            len += 1;
        }
        let byte_size = size_of::<FSP_FSCTL_DIR_INFO>().checked_add(len * 2)?;
        if byte_size > u16::MAX as usize {
            return None;
        }
        self.header.size = byte_size as u16;
        self.header.file_info = *info;
        self.header.padding = [0u8; 24];
        Some(&mut self.header)
    }

    /// Returns the 8-byte aligned record footprint that WinFsp reserves inside a directory buffer.
    #[inline]
    pub const fn aligned_entry_size(name_utf16_len: usize) -> usize {
        align_up_8(size_of::<FSP_FSCTL_DIR_INFO>() + name_utf16_len * 2)
    }
}

/// Prefix of WinFsp's runtime `FSP_FILE_SYSTEM` handle exposing `version` and `user_context`.
#[repr(C)]
pub struct FSP_FILE_SYSTEM {
    pub version: u16,
    pub user_context: *mut c_void,
    _opaque: [u8; 0],
}

/// Per-callback thread-local operation context returned by `FspFileSystemGetOperationContext`.
#[repr(C)]
pub struct FSP_FILE_SYSTEM_OPERATION_CONTEXT {
    pub request: *mut c_void,
    pub response: *mut c_void,
}

/// Full 64-slot virtual dispatch table (`FSP_FILE_SYSTEM_INTERFACE`, 512 bytes on 64-bit).
#[repr(C)]
pub struct FSP_FILE_SYSTEM_INTERFACE {
    /* 00 */
    pub get_volume_info:
        Option<extern "system" fn(*mut FSP_FILE_SYSTEM, *mut FSP_FSCTL_VOLUME_INFO) -> NTSTATUS>,
    /* 01 */
    pub set_volume_label: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *const u16,
            *mut FSP_FSCTL_VOLUME_INFO,
        ) -> NTSTATUS,
    >,
    /* 02 */
    pub get_security_by_name: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *const u16,
            *mut u32,
            *mut c_void,
            *mut usize,
        ) -> NTSTATUS,
    >,
    /* 03 */
    pub create: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *const u16,
            u32,
            u32,
            u32,
            *mut c_void,
            u64,
            *mut *mut c_void,
            *mut FSP_FSCTL_FILE_INFO,
        ) -> NTSTATUS,
    >,
    /* 04 */
    pub open: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *const u16,
            u32,
            u32,
            *mut *mut c_void,
            *mut FSP_FSCTL_FILE_INFO,
        ) -> NTSTATUS,
    >,
    /* 05 */
    pub overwrite: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *mut c_void,
            u32,
            BOOLEAN,
            u64,
            *mut FSP_FSCTL_FILE_INFO,
        ) -> NTSTATUS,
    >,
    /* 06 */
    pub cleanup: Option<extern "system" fn(*mut FSP_FILE_SYSTEM, *mut c_void, *const u16, u32)>,
    /* 07 */
    pub close: Option<extern "system" fn(*mut FSP_FILE_SYSTEM, *mut c_void)>,
    /* 08 */
    pub read: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *mut c_void,
            *mut c_void,
            u64,
            u32,
            *mut u32,
        ) -> NTSTATUS,
    >,
    /* 09 */
    pub write: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *mut c_void,
            *const c_void,
            u64,
            u32,
            BOOLEAN,
            BOOLEAN,
            *mut u32,
            *mut FSP_FSCTL_FILE_INFO,
        ) -> NTSTATUS,
    >,
    /* 10 */
    pub flush: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *mut c_void,
            *mut FSP_FSCTL_FILE_INFO,
        ) -> NTSTATUS,
    >,
    /* 11 */
    pub get_file_info: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *mut c_void,
            *mut FSP_FSCTL_FILE_INFO,
        ) -> NTSTATUS,
    >,
    /* 12 */
    pub set_basic_info: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *mut c_void,
            u32,
            u64,
            u64,
            u64,
            u64,
            *mut FSP_FSCTL_FILE_INFO,
        ) -> NTSTATUS,
    >,
    /* 13 */
    pub set_file_size: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *mut c_void,
            u64,
            BOOLEAN,
            *mut FSP_FSCTL_FILE_INFO,
        ) -> NTSTATUS,
    >,
    /* 14 */
    pub can_delete:
        Option<extern "system" fn(*mut FSP_FILE_SYSTEM, *mut c_void, *const u16) -> NTSTATUS>,
    /* 15 */
    pub rename: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *mut c_void,
            *const u16,
            *const u16,
            BOOLEAN,
        ) -> NTSTATUS,
    >,
    /* 16 */
    pub get_security: Option<
        extern "system" fn(*mut FSP_FILE_SYSTEM, *mut c_void, *mut c_void, *mut usize) -> NTSTATUS,
    >,
    /* 17 */
    pub set_security:
        Option<extern "system" fn(*mut FSP_FILE_SYSTEM, *mut c_void, u32, *mut c_void) -> NTSTATUS>,
    /* 18 */
    pub read_directory: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *mut c_void,
            *const u16,
            *const u16,
            *mut c_void,
            u32,
            *mut u32,
        ) -> NTSTATUS,
    >,
    /* 19 */
    pub resolve_reparse_points: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *const u16,
            u32,
            BOOLEAN,
            *mut c_void,
            *mut c_void,
            *mut usize,
        ) -> NTSTATUS,
    >,
    /* 20 */
    pub get_reparse_point: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *mut c_void,
            *const u16,
            *mut c_void,
            *mut usize,
        ) -> NTSTATUS,
    >,
    /* 21 */
    pub set_reparse_point: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *mut c_void,
            *const u16,
            *mut c_void,
            usize,
        ) -> NTSTATUS,
    >,
    /* 22 */
    pub delete_reparse_point: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *mut c_void,
            *const u16,
            *mut c_void,
            usize,
        ) -> NTSTATUS,
    >,
    /* 23 */
    pub get_stream_info: Option<
        extern "system" fn(*mut FSP_FILE_SYSTEM, *mut c_void, *mut c_void, u32, *mut u32) -> NTSTATUS,
    >,
    /* 24 */
    pub get_dir_info_by_name: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *mut c_void,
            *const u16,
            *mut FSP_FSCTL_DIR_INFO,
        ) -> NTSTATUS,
    >,
    /* 25 */
    pub control: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *mut c_void,
            u32,
            *mut c_void,
            u32,
            *mut c_void,
            u32,
            *mut u32,
        ) -> NTSTATUS,
    >,
    /* 26 */
    pub set_delete: Option<
        extern "system" fn(*mut FSP_FILE_SYSTEM, *mut c_void, *const u16, BOOLEAN) -> NTSTATUS,
    >,
    /* 27 */
    #[allow(clippy::type_complexity)]
    pub create_ex: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *const u16,
            u32,
            u32,
            u32,
            *mut c_void,
            u64,
            *mut c_void,
            u32,
            BOOLEAN,
            *mut *mut c_void,
            *mut FSP_FSCTL_FILE_INFO,
        ) -> NTSTATUS,
    >,
    /* 28 */
    pub overwrite_ex: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *mut c_void,
            u32,
            BOOLEAN,
            u64,
            *mut c_void,
            u32,
            *mut FSP_FSCTL_FILE_INFO,
        ) -> NTSTATUS,
    >,
    /* 29 */
    pub get_ea: Option<
        extern "system" fn(*mut FSP_FILE_SYSTEM, *mut c_void, *mut c_void, u32, *mut u32) -> NTSTATUS,
    >,
    /* 30 */
    pub set_ea: Option<
        extern "system" fn(
            *mut FSP_FILE_SYSTEM,
            *mut c_void,
            *mut c_void,
            u32,
            *mut FSP_FSCTL_FILE_INFO,
        ) -> NTSTATUS,
    >,
    /* 31 */
    pub obsolete0: Option<extern "system" fn() -> NTSTATUS>,
    /* 32 */
    pub dispatcher_stopped: Option<extern "system" fn(*mut FSP_FILE_SYSTEM, BOOLEAN)>,
    /* 33..63 */
    pub reserved: [*mut c_void; 31],
}

// SAFETY: `FSP_FILE_SYSTEM_INTERFACE` only holds `extern "system"` function pointers and null
// reserved pointers (`reserved` is never dereferenced as thread-local mutable state).
unsafe impl Send for FSP_FILE_SYSTEM_INTERFACE {}
unsafe impl Sync for FSP_FILE_SYSTEM_INTERFACE {}

impl Default for FSP_FILE_SYSTEM_INTERFACE {
    fn default() -> Self {
        // SAFETY: All-zero representation corresponds to `None` for `Option<extern "system" fn>`
        // and null pointers for `reserved`.
        unsafe { core::mem::zeroed() }
    }
}

// ─── Compile-Time ABI Layout Assertions ──────────────────────────────────────
const _: () = {
    assert!(size_of::<FSP_FSCTL_VOLUME_PARAMS>() == 504);
    assert!(align_of::<FSP_FSCTL_VOLUME_PARAMS>() == 8);
    assert!(offset_of!(FSP_FSCTL_VOLUME_PARAMS, flags0) == 36);
    assert!(offset_of!(FSP_FSCTL_VOLUME_PARAMS, prefix) == 40);
    assert!(offset_of!(FSP_FSCTL_VOLUME_PARAMS, file_system_name) == 424);
    assert!(offset_of!(FSP_FSCTL_VOLUME_PARAMS, flags1) == 456);
    assert!(offset_of!(FSP_FSCTL_VOLUME_PARAMS, reserved64) == 488);

    assert!(size_of::<FSP_FSCTL_VOLUME_INFO>() == 88);
    assert!(align_of::<FSP_FSCTL_VOLUME_INFO>() == 8);

    assert!(size_of::<FSP_FSCTL_FILE_INFO>() == 72);
    assert!(align_of::<FSP_FSCTL_FILE_INFO>() == 8);

    assert!(size_of::<FSP_FSCTL_DIR_INFO>() == 104);
    assert!(align_of::<FSP_FSCTL_DIR_INFO>() == 8);
    assert!(offset_of!(FSP_FSCTL_DIR_INFO, file_info) == 8);
    assert!(offset_of!(FSP_FSCTL_DIR_INFO, padding) == 80);
    assert!(offset_of!(FSP_FSCTL_DIR_INFO, file_name_buf) == 104);
    assert!(offset_of!(DirInfoBuf<256>, name_buf) == 104);

    assert!(size_of::<FSP_FILE_SYSTEM_INTERFACE>() == 64 * size_of::<usize>());
    assert!(offset_of!(FSP_FILE_SYSTEM, user_context) == size_of::<usize>());
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_abi_struct_sizes_and_offsets() {
        assert_eq!(size_of::<FSP_FSCTL_VOLUME_PARAMS>(), 504);
        assert_eq!(align_of::<FSP_FSCTL_VOLUME_PARAMS>(), 8);
        assert_eq!(offset_of!(FSP_FSCTL_VOLUME_PARAMS, version), 0);
        assert_eq!(offset_of!(FSP_FSCTL_VOLUME_PARAMS, volume_creation_time), 8);
        assert_eq!(offset_of!(FSP_FSCTL_VOLUME_PARAMS, flags0), 36);
        assert_eq!(offset_of!(FSP_FSCTL_VOLUME_PARAMS, prefix), 40);
        assert_eq!(offset_of!(FSP_FSCTL_VOLUME_PARAMS, file_system_name), 424);
        assert_eq!(offset_of!(FSP_FSCTL_VOLUME_PARAMS, flags1), 456);
        assert_eq!(offset_of!(FSP_FSCTL_VOLUME_PARAMS, fsext_control_code), 480);
        assert_eq!(offset_of!(FSP_FSCTL_VOLUME_PARAMS, reserved32), 484);
        assert_eq!(offset_of!(FSP_FSCTL_VOLUME_PARAMS, reserved64), 488);

        assert_eq!(size_of::<FSP_FSCTL_VOLUME_INFO>(), 88);
        assert_eq!(offset_of!(FSP_FSCTL_VOLUME_INFO, volume_label_length), 16);
        assert_eq!(offset_of!(FSP_FSCTL_VOLUME_INFO, volume_label), 18);

        assert_eq!(size_of::<FSP_FSCTL_FILE_INFO>(), 72);
        assert_eq!(offset_of!(FSP_FSCTL_FILE_INFO, allocation_size), 8);
        assert_eq!(offset_of!(FSP_FSCTL_FILE_INFO, file_size), 16);
        assert_eq!(offset_of!(FSP_FSCTL_FILE_INFO, index_number), 56);
        assert_eq!(offset_of!(FSP_FSCTL_FILE_INFO, ea_size), 68);

        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<FSP_FSCTL_OPEN_FILE_INFO>(), 88);
            assert_eq!(size_of::<FSP_FILE_SYSTEM_OPERATION_CONTEXT>(), 16);
            assert_eq!(size_of::<FSP_FILE_SYSTEM_INTERFACE>(), 512);
            assert_eq!(offset_of!(FSP_FILE_SYSTEM, user_context), 8);
        }

        assert_eq!(size_of::<FSP_FSCTL_DIR_INFO>(), 104);
        assert_eq!(offset_of!(FSP_FSCTL_DIR_INFO, file_name_buf), 104);
        assert_eq!(offset_of!(DirInfoBuf<256>, name_buf), 104);
    }

    #[test]
    fn verify_dir_info_buf_serialization_and_alignment() {
        let mut buf = DirInfoBuf::<256>::default();
        let name: Vec<u16> = "hello.txt".encode_utf16().collect();
        let info = FSP_FSCTL_FILE_INFO {
            file_size: 1234,
            ..FSP_FSCTL_FILE_INFO::default()
        };

        let hdr = buf.write_entry(&name, &info).expect("fits in 256 chars");
        assert_eq!(hdr.size as usize, 104 + 9 * 2); // 122 bytes unpadded
        assert_eq!(hdr.file_info.file_size, 1234);
        assert_eq!(DirInfoBuf::<256>::aligned_entry_size(name.len()), 128); // 122 -> 128 (8B aligned)

        // Verify filename sits immediately at `(hdr as *const u8).add(104)`
        let tail_slice = unsafe {
            core::slice::from_raw_parts((hdr as *const FSP_FSCTL_DIR_INFO as *const u8).add(104) as *const u16, name.len())
        };
        assert_eq!(tail_slice, name.as_slice());
    }

    #[test]
    fn verify_dir_info_buf_write_entry_str_unicode_and_boundary() {
        let mut buf = DirInfoBuf::<256>::default();
        let info = FSP_FSCTL_FILE_INFO {
            file_size: 4242,
            ..FSP_FSCTL_FILE_INFO::default()
        };

        // Korean + astral emoji (surrogate pair in UTF-16)
        let mixed = "보고서_🚀.pdf";
        let expected: Vec<u16> = mixed.encode_utf16().collect();
        let hdr = buf
            .write_entry_str(mixed, &info)
            .expect("unicode name fits");
        assert_eq!(hdr.size as usize, 104 + expected.len() * 2);
        assert_eq!(hdr.file_info.file_size, 4242);
        let tail = unsafe {
            core::slice::from_raw_parts(
                (hdr as *const FSP_FSCTL_DIR_INFO as *const u8).add(104) as *const u16,
                expected.len(),
            )
        };
        assert_eq!(tail, expected.as_slice());

        // Exact 256 UTF-16 unit boundary succeeds; 257 fails with None
        let exact_256 = "a".repeat(256);
        let hdr256 = buf
            .write_entry_str(&exact_256, &info)
            .expect("exact 256 units fits");
        assert_eq!(hdr256.size as usize, 104 + 256 * 2);

        let over_257 = "a".repeat(257);
        assert!(buf.write_entry_str(&over_257, &info).is_none());
    }
}
