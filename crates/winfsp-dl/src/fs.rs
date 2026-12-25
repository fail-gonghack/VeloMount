// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Safe Rust `FileSystem` trait and strongly typed request/metadata structures.

use core::fmt;
use core::ops::{BitAnd, BitOr, BitOrAssign};
use std::borrow::Cow;

use crate::abi::FSP_FSCTL_FILE_INFO;
use crate::dir::{DirEntry, DirReadRequest};
use crate::path::FspPath;
use crate::status::{FspResult, NtStatus};
use crate::win32::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_DIRECTORY_FILE, INVALID_FILE_ATTRIBUTES};

/// File and directory metadata structure (`FSP_FSCTL_FILE_INFO`, 72 bytes).
pub type FileInfo = FSP_FSCTL_FILE_INFO;

impl FSP_FSCTL_FILE_INFO {
    /// Returns `true` if `FILE_ATTRIBUTE_DIRECTORY` is set on `file_attributes`.
    #[inline]
    pub const fn is_directory(&self) -> bool {
        (self.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
    }
}

/// Volume capacity and label returned by `FileSystem::get_volume_info`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeInfo {
    pub total_size: u64,
    pub free_size: u64,
    /// Volume label displayed in Windows Explorer (automatically truncated to 32 UTF-16 units).
    pub volume_label: String,
}

/// Parameters accompanying a `FileSystem::create` request.
#[derive(Clone, Copy, Debug)]
pub struct CreateRequest<'a> {
    pub create_options: u32,
    pub granted_access: u32,
    pub file_attributes: u32,
    pub allocation_size: u64,
    pub security_descriptor: Option<&'a [u8]>,
}

impl CreateRequest<'_> {
    /// Returns `true` when the kernel is creating a directory (`FILE_DIRECTORY_FILE`).
    #[inline]
    pub const fn is_directory(&self) -> bool {
        (self.create_options & FILE_DIRECTORY_FILE) != 0
    }
}

/// Positioning and boundary mode for `FileSystem::write`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteMode {
    pub offset: u64,
    /// When `true`, ignore `offset` and append directly at the current end-of-file.
    pub write_to_eof: bool,
    /// When `true`, do not extend the file beyond its current `file_size` (clamp to EOF).
    pub constrained_io: bool,
}

/// Normalized metadata update passed to `FileSystem::set_basic_info`.
///
/// Any field that is `None` must remain unmodified.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BasicInfoUpdate {
    pub file_attributes: Option<u32>,
    pub creation_time: Option<u64>,
    pub last_access_time: Option<u64>,
    pub last_write_time: Option<u64>,
    pub change_time: Option<u64>,
}

impl BasicInfoUpdate {
    /// Translates WinFsp's raw `SetBasicInfo` sentinels into `Option` fields:
    /// - `file_attributes == INVALID_FILE_ATTRIBUTES` (`0xFFFFFFFF`) -> `None` (keep unchanged)
    /// - `file_attributes == 0` -> `Some(FILE_ATTRIBUTE_NORMAL)`
    /// - timestamp `== 0` -> `None` (keep unchanged)
    pub(crate) const fn from_raw(
        raw_attributes: u32,
        creation_time: u64,
        last_access_time: u64,
        last_write_time: u64,
        change_time: u64,
    ) -> Self {
        let file_attributes = if raw_attributes == INVALID_FILE_ATTRIBUTES {
            None
        } else if raw_attributes == 0 {
            Some(FILE_ATTRIBUTE_NORMAL)
        } else {
            Some(raw_attributes)
        };
        Self {
            file_attributes,
            creation_time: if creation_time == 0 { None } else { Some(creation_time) },
            last_access_time: if last_access_time == 0 { None } else { Some(last_access_time) },
            last_write_time: if last_write_time == 0 { None } else { Some(last_write_time) },
            change_time: if change_time == 0 { None } else { Some(change_time) },
        }
    }
}

/// Bitmask flags passed to `FileSystem::cleanup`.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct CleanupFlags(u32);

impl CleanupFlags {
    pub const NONE: Self = Self(0);
    /// Phase 2 of Windows 2-phase deletion (`FspCleanupDelete`): perform actual file/dir removal now.
    pub const DELETE: Self = Self(0x01);
    pub const SET_ALLOCATION_SIZE: Self = Self(0x02);
    pub const SET_ARCHIVE_BIT: Self = Self(0x10);
    pub const SET_LAST_ACCESS_TIME: Self = Self(0x20);
    pub const SET_LAST_WRITE_TIME: Self = Self(0x40);
    pub const SET_CHANGE_TIME: Self = Self(0x80);

    #[inline]
    pub const fn from_bits_retain(bits: u32) -> Self {
        Self(bits)
    }

    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for CleanupFlags {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for CleanupFlags {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for CleanupFlags {
    type Output = Self;
    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl fmt::Debug for CleanupFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CleanupFlags(0x{:02X})", self.0)
    }
}

/// Result returned by `FileSystem::get_security_by_name`.
#[derive(Clone, Debug)]
pub struct SecurityByName<'a> {
    pub file_attributes: u32,
    /// Self-relative `SECURITY_DESCRIPTOR` bytes, or `None` to use the volume's cached
    /// default permissive security descriptor.
    pub security_descriptor: Option<Cow<'a, [u8]>>,
}

impl SecurityByName<'static> {
    /// Uses the default permissive self-relative security descriptor for the given `file_attributes`.
    #[inline]
    pub const fn permissive(file_attributes: u32) -> Self {
        Self {
            file_attributes,
            security_descriptor: None,
        }
    }
}

/// Safe high-level WinFsp Native API filesystem trait.
///
/// Implementations can be written strictly under `#![forbid(unsafe_code)]`.
/// All C pointer conversions, security descriptor buffer negotiations, sentinel decodings,
/// and `catch_unwind` panic guards are handled inside `winfsp-dl`.
pub trait FileSystem: Send + Sync + 'static {
    /// Handle-scoped state created on `create` / `open` and reclaimed on `close`.
    type FileContext: Send + Sync + 'static;

    /// Set to `true` when the filesystem implements `get_dir_info_by_name` (including
    /// case-insensitive matching and returning the entry's case-preserved original filename).
    ///
    /// `FileSystemHost` atomically enables both the `GetDirInfoByName` vtable slot and
    /// `VolumeParams.PassQueryDirectoryFileName` based on this constant.
    const SUPPORTS_GET_DIR_INFO_BY_NAME: bool = false;

    // ─── Volume Operations ───────────────────────────────────────────────
    fn get_volume_info(&self) -> FspResult<VolumeInfo>;

    fn set_volume_label(&self, _label: &FspPath<'_>) -> FspResult<VolumeInfo> {
        Err(NtStatus::INVALID_DEVICE_REQUEST)
    }

    // ─── Path Lookup & Security ──────────────────────────────────────────
    fn get_security_by_name(&self, path: &FspPath<'_>) -> FspResult<SecurityByName<'_>>;

    // ─── Handle Lifecycle ────────────────────────────────────────────────
    fn create(
        &self,
        path: &FspPath<'_>,
        req: CreateRequest<'_>,
    ) -> FspResult<(Self::FileContext, FileInfo)>;

    fn open(
        &self,
        path: &FspPath<'_>,
        create_options: u32,
        granted_access: u32,
    ) -> FspResult<(Self::FileContext, FileInfo)>;

    fn overwrite(
        &self,
        context: &Self::FileContext,
        file_attributes: u32,
        replace_file_attributes: bool,
        allocation_size: u64,
    ) -> FspResult<FileInfo>;

    fn cleanup(
        &self,
        context: &Self::FileContext,
        file_name: Option<&FspPath<'_>>,
        flags: CleanupFlags,
    );

    fn close(&self, _context: Self::FileContext) {}

    // ─── Data I/O ────────────────────────────────────────────────────────
    /// Reads up to `buf.len()` bytes starting at `offset`.
    /// Returning `Ok(0)` when `buf.len() > 0` is automatically mapped to `STATUS_END_OF_FILE`.
    fn read(&self, context: &Self::FileContext, offset: u64, buf: &mut [u8]) -> FspResult<usize>;

    fn write(
        &self,
        context: &Self::FileContext,
        mode: WriteMode,
        buf: &[u8],
    ) -> FspResult<(usize, FileInfo)>;

    fn flush(&self, _context: Option<&Self::FileContext>) -> FspResult<Option<FileInfo>> {
        Ok(None)
    }

    // ─── File Metadata & Sizing ──────────────────────────────────────────
    fn get_file_info(&self, context: &Self::FileContext) -> FspResult<FileInfo>;

    fn set_basic_info(
        &self,
        context: &Self::FileContext,
        update: BasicInfoUpdate,
    ) -> FspResult<FileInfo>;

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        set_allocation_size: bool,
    ) -> FspResult<FileInfo>;

    // ─── Deletion Check & Atomic Rename ──────────────────────────────────
    fn can_delete(&self, context: &Self::FileContext, path: &FspPath<'_>) -> FspResult<()>;

    fn rename(
        &self,
        context: &Self::FileContext,
        old_path: &FspPath<'_>,
        new_path: &FspPath<'_>,
        replace_if_exists: bool,
    ) -> FspResult<()>;

    // ─── Handle Security ─────────────────────────────────────────────────
    fn get_security(&self, _context: &Self::FileContext) -> FspResult<Option<Vec<u8>>> {
        Ok(None)
    }

    fn set_security(
        &self,
        _context: &Self::FileContext,
        _security_information: u32,
        _modification_descriptor: &[u8],
    ) -> FspResult<()> {
        Ok(())
    }

    // ─── Directory Enumeration ───────────────────────────────────────────
    fn read_directory(
        &self,
        context: &Self::FileContext,
        req: &mut DirReadRequest<'_>,
    ) -> FspResult<u32>;

    fn get_dir_info_by_name(
        &self,
        _parent_context: &Self::FileContext,
        _child_name: &FspPath<'_>,
    ) -> FspResult<DirEntry> {
        Err(NtStatus::INVALID_DEVICE_REQUEST)
    }

    fn on_dispatcher_stopped(&self, _normally: bool) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_info_sentinel_decoding() {
        let unchanged = BasicInfoUpdate::from_raw(INVALID_FILE_ATTRIBUTES, 0, 0, 0, 0);
        assert_eq!(unchanged.file_attributes, None);
        assert_eq!(unchanged.creation_time, None);

        let cleared = BasicInfoUpdate::from_raw(0, 100, 0, 200, 0);
        assert_eq!(cleared.file_attributes, Some(FILE_ATTRIBUTE_NORMAL));
        assert_eq!(cleared.creation_time, Some(100));
        assert_eq!(cleared.last_access_time, None);
        assert_eq!(cleared.last_write_time, Some(200));
    }

    #[test]
    fn cleanup_flags_bit_operations() {
        let flags = CleanupFlags::DELETE | CleanupFlags::SET_LAST_WRITE_TIME;
        assert!(flags.contains(CleanupFlags::DELETE));
        assert!(flags.contains(CleanupFlags::SET_LAST_WRITE_TIME));
        assert!(!flags.contains(CleanupFlags::SET_ARCHIVE_BIT));
    }
}
