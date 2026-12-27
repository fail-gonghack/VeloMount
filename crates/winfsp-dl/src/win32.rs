// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Minimal frozen Win32 FFI declarations (`kernel32` and `advapi32`) so that
//! `winfsp-dl` compiles with zero heavy OS-binding crate dependencies on both
//! MSVC and GNU toolchains.

use core::ffi::c_void;

pub const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
pub const KEY_READ: u32 = 0x0002_0019;
pub const KEY_WOW64_64KEY: u32 = 0x0100;
pub const KEY_WOW64_32KEY: u32 = 0x0200;

pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const ERROR_SUCCESS: u32 = 0;

pub const LOAD_WITH_ALTERED_SEARCH_PATH: u32 = 0x0000_0008;
pub const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x0000_0100;
pub const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

pub const SDDL_REVISION_1: u32 = 1;
pub const TOKEN_QUERY: u32 = 0x0008;
pub const TOKEN_USER_INFO_CLASS: u32 = 1;
pub const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
pub const GROUP_SECURITY_INFORMATION: u32 = 0x0000_0002;
pub const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;

#[repr(C)]
pub struct SID_AND_ATTRIBUTES {
    pub sid: *mut c_void,
    pub attributes: u32,
}

#[repr(C)]
pub struct TOKEN_USER {
    pub user: SID_AND_ATTRIBUTES,
}

// Standard Windows File Attributes
pub const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
pub const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
pub const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
pub const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x0000_0020;
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
pub const FILE_ATTRIBUTE_TEMPORARY: u32 = 0x0000_0100;
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
pub const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;

// Standard NT CreateOptions flags
pub const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
pub const FILE_WRITE_THROUGH: u32 = 0x0000_0002;
pub const FILE_SEQUENTIAL_ONLY: u32 = 0x0000_0004;
pub const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
pub const FILE_DELETE_ON_CLOSE: u32 = 0x0000_1000;

#[link(name = "kernel32")]
extern "system" {
    pub fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: isize, dw_flags: u32) -> isize;
    pub fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *mut c_void;
    pub fn FreeLibrary(h_lib_module: isize) -> i32;
    pub fn GetLastError() -> u32;
    pub fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    pub fn GetCurrentProcess() -> isize;
    pub fn CloseHandle(h_object: isize) -> i32;
    pub fn GetSystemTimeAsFileTime(lp_system_time_as_file_time: *mut u64);
    pub fn GetDiskFreeSpaceExW(
        lp_directory_name: *const u16,
        lp_free_bytes_available_to_caller: *mut u64,
        lp_total_number_of_bytes: *mut u64,
        lp_total_number_of_free_bytes: *mut u64,
    ) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    pub fn RegOpenKeyExW(
        h_key: isize,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut isize,
    ) -> u32;

    pub fn RegQueryValueExW(
        h_key: isize,
        lp_value_name: *const u16,
        lp_reserved: *const u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> u32;

    pub fn RegCloseKey(h_key: isize) -> u32;

    pub fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_security_descriptor: *const u16,
        string_sd_revision: u32,
        security_descriptor: *mut *mut c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;

    pub fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        security_descriptor: *const c_void,
        requested_string_sd_revision: u32,
        security_information: u32,
        string_security_descriptor: *mut *mut u16,
        string_security_descriptor_len: *mut u32,
    ) -> i32;

    pub fn OpenProcessToken(
        process_handle: isize,
        desired_access: u32,
        token_handle: *mut isize,
    ) -> i32;

    pub fn GetTokenInformation(
        token_handle: isize,
        token_information_class: u32,
        token_information: *mut c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;

    pub fn ConvertSidToStringSidW(sid: *const c_void, string_sid: *mut *mut u16) -> i32;
}

/// Queries the current Windows process token and returns the calling user's SID in canonical
/// string form (e.g. `"S-1-5-21-..."`), or `None` if unavailable.
pub fn current_user_sid_string() -> Option<String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    let mut token: isize = 0;
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token == 0 {
        return None;
    }

    struct HandleGuard(isize);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }
    let _token_guard = HandleGuard(token);

    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER_INFO_CLASS,
            core::ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    if needed < core::mem::size_of::<TOKEN_USER>() as u32 || needed > 65_536 {
        return None;
    }

    // Allocate aligned storage for `TOKEN_USER` + trailing variable-length SID bytes
    let word_len = (needed as usize).div_ceil(core::mem::size_of::<usize>());
    let mut buf = vec![0usize; word_len];
    let ok_info = unsafe {
        GetTokenInformation(
            token,
            TOKEN_USER_INFO_CLASS,
            buf.as_mut_ptr() as *mut c_void,
            needed,
            &mut needed,
        )
    };
    if ok_info == 0 {
        return None;
    }

    let tu = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    if tu.user.sid.is_null() {
        return None;
    }

    let mut wide_ptr: *mut u16 = core::ptr::null_mut();
    let ok_str = unsafe { ConvertSidToStringSidW(tu.user.sid, &mut wide_ptr) };
    if ok_str == 0 || wide_ptr.is_null() {
        return None;
    }

    struct LocalGuard(*mut c_void);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }
    let _str_guard = LocalGuard(wide_ptr as *mut c_void);

    let mut len = 0usize;
    while len < 256 && unsafe { *wide_ptr.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { core::slice::from_raw_parts(wide_ptr, len) };
    let sid_str = OsString::from_wide(slice).to_string_lossy().into_owned();
    if sid_str.starts_with("S-1-") {
        Some(sid_str)
    } else {
        None
    }
}

/// Returns the current UTC system time as a Windows FILETIME
/// (100-nanosecond intervals since January 1, 1601).
#[inline]
pub fn now_filetime() -> u64 {
    let mut ft: u64 = 0;
    // SAFETY: Passing a valid aligned pointer to a stack `u64` (same layout as two `u32`s in `FILETIME`).
    unsafe {
        GetSystemTimeAsFileTime(&mut ft as *mut u64);
    }
    ft
}

/// Queries `(free_bytes_available_to_caller, total_bytes)` for the volume containing `path`.
/// Returns `None` if the directory or underlying volume is unavailable (e.g. an unplugged external SSD).
pub fn disk_space_for_path(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(core::iter::once(0))
        .collect();
    let mut avail: u64 = 0;
    let mut total: u64 = 0;
    let mut total_free: u64 = 0;
    // SAFETY: `wide` is null-terminated UTF-16 and all out-pointers reference valid aligned stack `u64`s.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut avail as *mut u64,
            &mut total as *mut u64,
            &mut total_free as *mut u64,
        )
    };
    if ok != 0 {
        Some((avail, total))
    } else {
        None
    }
}
