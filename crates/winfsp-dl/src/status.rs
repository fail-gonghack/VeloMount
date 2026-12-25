// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Windows `NTSTATUS` wrapper and status code constants used by WinFsp callbacks.

use core::fmt;

/// Typed wrapper around a Windows `NTSTATUS` 32-bit signed integer.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct NtStatus(pub i32);

/// Convenient result alias for WinFsp filesystem callbacks.
pub type FspResult<T> = Result<T, NtStatus>;

impl NtStatus {
    pub const SUCCESS: Self = Self(0x0000_0000);
    pub const PENDING: Self = Self(0x0000_0103);

    // Warning / informational codes (0x8000_xxxx)
    pub const BUFFER_OVERFLOW: Self = Self(0x8000_0005u32 as i32);
    pub const NO_MORE_FILES: Self = Self(0x8000_0006u32 as i32);

    // Error codes (0xC000_xxxx)
    pub const UNSUCCESSFUL: Self = Self(0xC000_0001u32 as i32);
    pub const NOT_IMPLEMENTED: Self = Self(0xC000_0002u32 as i32);
    pub const INVALID_INFO_CLASS: Self = Self(0xC000_0003u32 as i32);
    pub const INFO_LENGTH_MISMATCH: Self = Self(0xC000_0004u32 as i32);
    pub const ACCESS_VIOLATION: Self = Self(0xC000_0005u32 as i32);
    pub const INVALID_HANDLE: Self = Self(0xC000_0008u32 as i32);
    pub const INVALID_PARAMETER: Self = Self(0xC000_000Du32 as i32);
    pub const NO_SUCH_DEVICE: Self = Self(0xC000_000Eu32 as i32);
    pub const NO_SUCH_FILE: Self = Self(0xC000_000Fu32 as i32);
    pub const INVALID_DEVICE_REQUEST: Self = Self(0xC000_0010u32 as i32);
    pub const END_OF_FILE: Self = Self(0xC000_0011u32 as i32);
    pub const MORE_PROCESSING_REQUIRED: Self = Self(0xC000_0016u32 as i32);
    pub const NO_MEMORY: Self = Self(0xC000_0017u32 as i32);
    pub const CONFLICTING_ADDRESSES: Self = Self(0xC000_0018u32 as i32);
    pub const ACCESS_DENIED: Self = Self(0xC000_0022u32 as i32);
    pub const BUFFER_TOO_SMALL: Self = Self(0xC000_0023u32 as i32);
    pub const OBJECT_TYPE_MISMATCH: Self = Self(0xC000_0024u32 as i32);
    pub const OBJECT_NAME_INVALID: Self = Self(0xC000_0033u32 as i32);
    pub const OBJECT_NAME_NOT_FOUND: Self = Self(0xC000_0034u32 as i32);
    pub const OBJECT_NAME_COLLISION: Self = Self(0xC000_0035u32 as i32);
    pub const OBJECT_PATH_INVALID: Self = Self(0xC000_0039u32 as i32);
    pub const OBJECT_PATH_NOT_FOUND: Self = Self(0xC000_003Au32 as i32);
    pub const OBJECT_PATH_SYNTAX_BAD: Self = Self(0xC000_003Bu32 as i32);
    pub const SHARING_VIOLATION: Self = Self(0xC000_0043u32 as i32);
    pub const DELETE_PENDING: Self = Self(0xC000_0056u32 as i32);
    pub const DISK_FULL: Self = Self(0xC000_007Fu32 as i32);
    pub const MEDIA_WRITE_PROTECTED: Self = Self(0xC000_00A2u32 as i32);
    pub const IO_TIMEOUT: Self = Self(0xC000_00B5u32 as i32);
    pub const FILE_IS_A_DIRECTORY: Self = Self(0xC000_00BAu32 as i32);
    pub const NOT_SUPPORTED: Self = Self(0xC000_00BBu32 as i32);
    pub const INTERNAL_ERROR: Self = Self(0xC000_00E5u32 as i32);
    pub const DIRECTORY_NOT_EMPTY: Self = Self(0xC000_0101u32 as i32);
    pub const NOT_A_DIRECTORY: Self = Self(0xC000_0103u32 as i32);
    pub const CANNOT_DELETE: Self = Self(0xC000_0121u32 as i32);
    pub const FILE_DELETED: Self = Self(0xC000_0123u32 as i32);
    pub const FILE_CLOSED: Self = Self(0xC000_0128u32 as i32);

    /// Returns `true` for `NT_SUCCESS(status)` (`status >= 0`).
    #[inline]
    pub const fn is_success(self) -> bool {
        self.0 >= 0
    }

    /// Returns `true` when the status represents a failure (`status < 0`).
    #[inline]
    pub const fn is_error(self) -> bool {
        self.0 < 0
    }

    /// Converts this raw `NTSTATUS` into `FspResult<()>`.
    #[inline]
    pub const fn into_result(self) -> FspResult<()> {
        if self.is_success() {
            Ok(())
        } else {
            Err(self)
        }
    }

    /// Maps a Win32 error code to `NtStatus` using the loaded WinFsp runtime
    /// when available, with a pure-Rust fallback for common codes.
    pub fn from_win32(win32_error: u32) -> Self {
        if win32_error == 0 {
            return Self::SUCCESS;
        }
        if let Ok(api) = crate::loader::winfsp_api() {
            // SAFETY: `FspNtStatusFromWin32` is a pure mapping function with no pointer args.
            return Self(unsafe { (api.nt_status_from_win32)(win32_error) });
        }
        match win32_error {
            2 => Self::OBJECT_NAME_NOT_FOUND, // ERROR_FILE_NOT_FOUND
            3 => Self::OBJECT_PATH_NOT_FOUND, // ERROR_PATH_NOT_FOUND
            5 => Self::ACCESS_DENIED,         // ERROR_ACCESS_DENIED
            6 => Self::INVALID_HANDLE,        // ERROR_INVALID_HANDLE
            8 | 14 => Self::NO_MEMORY,        // ERROR_NOT_ENOUGH_MEMORY / ERROR_OUTOFMEMORY
            19 => Self::MEDIA_WRITE_PROTECTED,// ERROR_WRITE_PROTECT
            32 => Self::SHARING_VIOLATION,    // ERROR_SHARING_VIOLATION
            38 => Self::END_OF_FILE,          // ERROR_HANDLE_EOF
            50 => Self::NOT_SUPPORTED,        // ERROR_NOT_SUPPORTED
            80 | 183 => Self::OBJECT_NAME_COLLISION, // ERROR_FILE_EXISTS / ERROR_ALREADY_EXISTS
            87 => Self::INVALID_PARAMETER,    // ERROR_INVALID_PARAMETER
            112 => Self::DISK_FULL,           // ERROR_DISK_FULL
            122 => Self::BUFFER_TOO_SMALL,    // ERROR_INSUFFICIENT_BUFFER
            123 => Self::OBJECT_NAME_INVALID, // ERROR_INVALID_NAME
            145 => Self::DIRECTORY_NOT_EMPTY, // ERROR_DIR_NOT_EMPTY
            267 => Self::NOT_A_DIRECTORY,     // ERROR_DIRECTORY
            _ => Self::UNSUCCESSFUL,
        }
    }

    /// Maps this `NtStatus` to a Win32 error code when WinFsp is loaded.
    pub fn to_win32(self) -> u32 {
        if self.0 == 0 {
            return 0;
        }
        if let Ok(api) = crate::loader::winfsp_api() {
            // SAFETY: `FspWin32FromNtStatus` is a pure mapping function.
            return unsafe { (api.win32_from_nt_status)(self.0) };
        }
        1 // ERROR_INVALID_FUNCTION fallback
    }
}

impl fmt::Debug for NtStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NtStatus(0x{:08X})", self.0 as u32)
    }
}

impl fmt::Display for NtStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NTSTATUS 0x{:08X}", self.0 as u32)
    }
}

impl std::error::Error for NtStatus {}

impl From<std::io::Error> for NtStatus {
    fn from(err: std::io::Error) -> Self {
        if let Some(raw) = err.raw_os_error() {
            return Self::from_win32(raw as u32);
        }
        use std::io::ErrorKind;
        match err.kind() {
            ErrorKind::NotFound => Self::OBJECT_NAME_NOT_FOUND,
            ErrorKind::PermissionDenied => Self::ACCESS_DENIED,
            ErrorKind::AlreadyExists => Self::OBJECT_NAME_COLLISION,
            ErrorKind::InvalidInput | ErrorKind::InvalidData => Self::INVALID_PARAMETER,
            ErrorKind::TimedOut => Self::IO_TIMEOUT,
            ErrorKind::WriteZero | ErrorKind::UnexpectedEof => Self::END_OF_FILE,
            ErrorKind::Unsupported => Self::NOT_SUPPORTED,
            ErrorKind::OutOfMemory => Self::NO_MEMORY,
            _ => Self::INTERNAL_ERROR,
        }
    }
}
