// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Runtime registry discovery and `LoadLibraryExW` + `GetProcAddress` loader for WinFsp DLLs.

use core::ffi::c_void;
use std::ffi::OsString;
use std::fmt;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::abi::{
    BOOLEAN, FSP_FILE_SYSTEM, FSP_FILE_SYSTEM_INTERFACE, FSP_FILE_SYSTEM_OPERATION_CONTEXT,
    FSP_FSCTL_DIR_INFO, FSP_FSCTL_VOLUME_PARAMS, NTSTATUS,
};
use crate::win32;

/// Architecture-specific WinFsp runtime DLL filename.
#[cfg(target_arch = "x86_64")]
pub const WINFSP_DLL_NAME: &str = "winfsp-x64.dll";

#[cfg(target_arch = "aarch64")]
pub const WINFSP_DLL_NAME: &str = "winfsp-a64.dll";

#[cfg(target_arch = "x86")]
pub const WINFSP_DLL_NAME: &str = "winfsp-x86.dll";

/// Errors returned while locating or loading the WinFsp runtime DLL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoadError {
    /// `HKLM\SOFTWARE\WinFsp` `InstallDir` could not be found in the registry.
    RegistryNotFound { win32_error: u32 },
    /// The resolved WinFsp DLL path does not exist on disk.
    DllNotFound(PathBuf),
    /// `LoadLibraryExW` failed to load the WinFsp DLL.
    LoadLibraryFailed { path: PathBuf, win32_error: u32 },
    /// `GetProcAddress` failed to resolve a required symbol from the DLL.
    MissingSymbol {
        symbol: &'static str,
        win32_error: u32,
    },
}

impl LoadError {
    /// Returns `true` when WinFsp is missing from the registry or its runtime DLL does not exist on disk.
    #[inline]
    pub const fn is_not_installed(&self) -> bool {
        matches!(self, Self::RegistryNotFound { .. } | Self::DllNotFound(_))
    }
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RegistryNotFound { win32_error } => write!(
                f,
                "WinFsp installation not found in registry HKLM\\SOFTWARE\\WinFsp (Win32 error {})",
                win32_error
            ),
            Self::DllNotFound(path) => {
                write!(f, "WinFsp runtime DLL does not exist at '{}'", path.display())
            }
            Self::LoadLibraryFailed { path, win32_error } => write!(
                f,
                "LoadLibraryExW failed for '{}' (Win32 error {})",
                path.display(),
                win32_error
            ),
            Self::MissingSymbol {
                symbol,
                win32_error,
            } => write!(
                f,
                "GetProcAddress failed to resolve '{}' in WinFsp DLL (Win32 error {})",
                symbol, win32_error
            ),
        }
    }
}

impl std::error::Error for LoadError {}

/// Dynamically resolved function pointer table for the WinFsp Native API.
pub struct WinFspApi {
    module: isize,
    dll_path: PathBuf,

    pub version: unsafe extern "system" fn(version: *mut u32) -> NTSTATUS,
    pub preflight:
        unsafe extern "system" fn(device_path: *const u16, mount_point: *const u16) -> NTSTATUS,
    pub create: unsafe extern "system" fn(
        device_path: *const u16,
        volume_params: *const FSP_FSCTL_VOLUME_PARAMS,
        interface: *const FSP_FILE_SYSTEM_INTERFACE,
        out_fs: *mut *mut FSP_FILE_SYSTEM,
    ) -> NTSTATUS,
    pub delete: unsafe extern "system" fn(fs: *mut FSP_FILE_SYSTEM),
    pub set_mount_point_ex: unsafe extern "system" fn(
        fs: *mut FSP_FILE_SYSTEM,
        mount_point: *const u16,
        security_descriptor: *mut c_void,
    ) -> NTSTATUS,
    pub remove_mount_point: unsafe extern "system" fn(fs: *mut FSP_FILE_SYSTEM),
    pub mount_point_f: unsafe extern "system" fn(fs: *mut FSP_FILE_SYSTEM) -> *mut u16,
    pub start_dispatcher:
        unsafe extern "system" fn(fs: *mut FSP_FILE_SYSTEM, thread_count: u32) -> NTSTATUS,
    pub stop_dispatcher: unsafe extern "system" fn(fs: *mut FSP_FILE_SYSTEM),
    pub get_operation_context:
        unsafe extern "system" fn() -> *mut FSP_FILE_SYSTEM_OPERATION_CONTEXT,

    pub add_dir_info: unsafe extern "system" fn(
        dir_info: *mut FSP_FSCTL_DIR_INFO,
        buffer: *mut c_void,
        length: u32,
        bytes_transferred: *mut u32,
    ) -> BOOLEAN,
    pub acquire_directory_buffer_ex: unsafe extern "system" fn(
        dir_buffer: *mut *mut c_void,
        reset: BOOLEAN,
        capacity_hint: u32,
        result: *mut NTSTATUS,
    ) -> BOOLEAN,
    pub fill_directory_buffer: unsafe extern "system" fn(
        dir_buffer: *mut *mut c_void,
        dir_info: *mut FSP_FSCTL_DIR_INFO,
        result: *mut NTSTATUS,
    ) -> BOOLEAN,
    pub release_directory_buffer: unsafe extern "system" fn(dir_buffer: *mut *mut c_void),
    pub read_directory_buffer: unsafe extern "system" fn(
        dir_buffer: *mut *mut c_void,
        marker: *const u16,
        buffer: *mut c_void,
        length: u32,
        bytes_transferred: *mut u32,
    ),
    pub delete_directory_buffer: unsafe extern "system" fn(dir_buffer: *mut *mut c_void),

    pub nt_status_from_win32: unsafe extern "system" fn(error: u32) -> NTSTATUS,
    pub win32_from_nt_status: unsafe extern "system" fn(status: NTSTATUS) -> u32,
}

// SAFETY: `WinFspApi` holds an immutable `HMODULE` and thread-safe C function pointers.
unsafe impl Send for WinFspApi {}
unsafe impl Sync for WinFspApi {}

static GLOBAL_API: OnceLock<WinFspApi> = OnceLock::new();
static LOAD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Returns a `'static` reference to the lazily loaded global `WinFspApi` instance.
///
/// Only successful loads are memoized so that if WinFsp is installed while the host
/// application is already running, subsequent calls immediately detect and load it
/// without requiring an application restart.
pub fn winfsp_api() -> Result<&'static WinFspApi, LoadError> {
    if let Some(api) = GLOBAL_API.get() {
        return Ok(api);
    }
    let _guard = LOAD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(api) = GLOBAL_API.get() {
        return Ok(api);
    }
    let dll_path = find_winfsp_dll_path()?;
    let loaded = WinFspApi::load_from_path(&dll_path)?;
    let _ = GLOBAL_API.set(loaded);
    GLOBAL_API.get().ok_or(LoadError::DllNotFound(dll_path))
}

/// Queries `HKLM\SOFTWARE\WinFsp` (32-bit `KEY_WOW64_32KEY` first, then 64-bit `KEY_WOW64_64KEY`)
/// for `InstallDir` and returns `{InstallDir}\bin\{winfsp-<arch>.dll}`.
///
/// If the `WINFSP_DLL_PATH` environment variable is set, it takes precedence.
pub fn find_winfsp_dll_path() -> Result<PathBuf, LoadError> {
    if let Some(override_path) = std::env::var_os("WINFSP_DLL_PATH") {
        if !override_path.is_empty() {
            return Ok(PathBuf::from(override_path));
        }
    }

    let install_dir = query_registry_install_dir(win32::KEY_WOW64_32KEY)
        .or_else(|_| query_registry_install_dir(win32::KEY_WOW64_64KEY))?;

    Ok(install_dir.join("bin").join(WINFSP_DLL_NAME))
}

fn query_registry_install_dir(wow64_flag: u32) -> Result<PathBuf, LoadError> {
    let subkey: Vec<u16> = "SOFTWARE\\WinFsp\0".encode_utf16().collect();
    let value_name: Vec<u16> = "InstallDir\0".encode_utf16().collect();

    let mut hkey: isize = 0;
    // SAFETY: `subkey` is null-terminated UTF-16 and `hkey` is a valid out-pointer.
    let open_rc = unsafe {
        win32::RegOpenKeyExW(
            win32::HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            win32::KEY_READ | wow64_flag,
            &mut hkey,
        )
    };
    if open_rc != win32::ERROR_SUCCESS {
        return Err(LoadError::RegistryNotFound {
            win32_error: open_rc,
        });
    }

    struct KeyGuard(isize);
    impl Drop for KeyGuard {
        fn drop(&mut self) {
            unsafe {
                win32::RegCloseKey(self.0);
            }
        }
    }
    let _guard = KeyGuard(hkey);

    let mut value_type: u32 = 0;
    let mut byte_len: u32 = 0;
    // Query buffer size first
    let size_rc = unsafe {
        win32::RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            core::ptr::null(),
            &mut value_type,
            core::ptr::null_mut(),
            &mut byte_len,
        )
    };
    if size_rc != win32::ERROR_SUCCESS || byte_len < 2 {
        return Err(LoadError::RegistryNotFound {
            win32_error: size_rc,
        });
    }
    if value_type != win32::REG_SZ && value_type != win32::REG_EXPAND_SZ {
        return Err(LoadError::RegistryNotFound { win32_error: 13 }); // ERROR_INVALID_DATA
    }

    let u16_cap = (byte_len as usize).div_ceil(2);
    let mut buf = vec![0u16; u16_cap];
    let mut actual_bytes = (u16_cap * 2) as u32;
    let read_rc = unsafe {
        win32::RegQueryValueExW(
            hkey,
            value_name.as_ptr(),
            core::ptr::null(),
            &mut value_type,
            buf.as_mut_ptr() as *mut u8,
            &mut actual_bytes,
        )
    };
    if read_rc != win32::ERROR_SUCCESS {
        return Err(LoadError::RegistryNotFound {
            win32_error: read_rc,
        });
    }

    let units = (actual_bytes as usize) / 2;
    let slice = &buf[..units];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Ok(PathBuf::from(OsString::from_wide(&slice[..end])))
}

impl WinFspApi {
    /// Loads a WinFsp runtime DLL from an explicit filesystem path using secure DLL search flags.
    pub fn load_from_path(path: &Path) -> Result<Self, LoadError> {
        if !path.is_file() {
            return Err(LoadError::DllNotFound(path.to_path_buf()));
        }

        let wide_path: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(core::iter::once(0))
            .collect();

        // Use hardened search flags so Windows only searches the target DLL's directory and System32.
        let mut module = unsafe {
            win32::LoadLibraryExW(
                wide_path.as_ptr(),
                0,
                win32::LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | win32::LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        if module == 0 {
            // Fallback for environments with relative paths where LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR fails (ERROR_INVALID_PARAMETER).
            if let Ok(canon) = std::fs::canonicalize(path) {
                let wide_canon: Vec<u16> = canon
                    .as_os_str()
                    .encode_wide()
                    .chain(core::iter::once(0))
                    .collect();
                module = unsafe {
                    win32::LoadLibraryExW(
                        wide_canon.as_ptr(),
                        0,
                        win32::LOAD_WITH_ALTERED_SEARCH_PATH,
                    )
                };
            }
        }
        if module == 0 {
            let err = unsafe { win32::GetLastError() };
            return Err(LoadError::LoadLibraryFailed {
                path: path.to_path_buf(),
                win32_error: err,
            });
        }

        struct ModuleGuard(isize);
        impl Drop for ModuleGuard {
            fn drop(&mut self) {
                if self.0 != 0 {
                    unsafe {
                        win32::FreeLibrary(self.0);
                    }
                }
            }
        }
        let mut guard = ModuleGuard(module);

        unsafe fn get_sym<F: Copy>(
            module: isize,
            c_name: &'static [u8],
            label: &'static str,
        ) -> Result<F, LoadError> {
            debug_assert_eq!(c_name.last().copied(), Some(0));
            debug_assert_eq!(core::mem::size_of::<F>(), core::mem::size_of::<*mut c_void>());
            let proc_addr = unsafe { win32::GetProcAddress(module, c_name.as_ptr()) };
            if proc_addr.is_null() {
                let err = unsafe { win32::GetLastError() };
                return Err(LoadError::MissingSymbol {
                    symbol: label,
                    win32_error: err,
                });
            }
            // SAFETY: `F` is a non-null `unsafe extern "system" fn` pointer of pointer size.
            Ok(unsafe { core::mem::transmute_copy(&proc_addr) })
        }

        let api = unsafe {
            Self {
                module,
                dll_path: path.to_path_buf(),
                version: get_sym(module, b"FspVersion\0", "FspVersion")?,
                preflight: get_sym(
                    module,
                    b"FspFileSystemPreflight\0",
                    "FspFileSystemPreflight",
                )?,
                create: get_sym(module, b"FspFileSystemCreate\0", "FspFileSystemCreate")?,
                delete: get_sym(module, b"FspFileSystemDelete\0", "FspFileSystemDelete")?,
                set_mount_point_ex: get_sym(
                    module,
                    b"FspFileSystemSetMountPointEx\0",
                    "FspFileSystemSetMountPointEx",
                )?,
                remove_mount_point: get_sym(
                    module,
                    b"FspFileSystemRemoveMountPoint\0",
                    "FspFileSystemRemoveMountPoint",
                )?,
                mount_point_f: get_sym(
                    module,
                    b"FspFileSystemMountPointF\0",
                    "FspFileSystemMountPointF",
                )?,
                start_dispatcher: get_sym(
                    module,
                    b"FspFileSystemStartDispatcher\0",
                    "FspFileSystemStartDispatcher",
                )?,
                stop_dispatcher: get_sym(
                    module,
                    b"FspFileSystemStopDispatcher\0",
                    "FspFileSystemStopDispatcher",
                )?,
                get_operation_context: get_sym(
                    module,
                    b"FspFileSystemGetOperationContext\0",
                    "FspFileSystemGetOperationContext",
                )?,
                add_dir_info: get_sym(
                    module,
                    b"FspFileSystemAddDirInfo\0",
                    "FspFileSystemAddDirInfo",
                )?,
                acquire_directory_buffer_ex: get_sym(
                    module,
                    b"FspFileSystemAcquireDirectoryBufferEx\0",
                    "FspFileSystemAcquireDirectoryBufferEx",
                )?,
                fill_directory_buffer: get_sym(
                    module,
                    b"FspFileSystemFillDirectoryBuffer\0",
                    "FspFileSystemFillDirectoryBuffer",
                )?,
                release_directory_buffer: get_sym(
                    module,
                    b"FspFileSystemReleaseDirectoryBuffer\0",
                    "FspFileSystemReleaseDirectoryBuffer",
                )?,
                read_directory_buffer: get_sym(
                    module,
                    b"FspFileSystemReadDirectoryBuffer\0",
                    "FspFileSystemReadDirectoryBuffer",
                )?,
                delete_directory_buffer: get_sym(
                    module,
                    b"FspFileSystemDeleteDirectoryBuffer\0",
                    "FspFileSystemDeleteDirectoryBuffer",
                )?,
                nt_status_from_win32: get_sym(
                    module,
                    b"FspNtStatusFromWin32\0",
                    "FspNtStatusFromWin32",
                )?,
                win32_from_nt_status: get_sym(
                    module,
                    b"FspWin32FromNtStatus\0",
                    "FspWin32FromNtStatus",
                )?,
            }
        };

        // Disarm FreeLibrary guard; module remains loaded.
        guard.0 = 0;
        Ok(api)
    }

    /// Returns the filesystem path of the loaded WinFsp runtime DLL.
    pub fn dll_path(&self) -> &Path {
        &self.dll_path
    }

    /// Returns the raw `HMODULE` handle.
    pub fn module_handle(&self) -> isize {
        self.module
    }

    /// Queries the runtime WinFsp version (`(major, minor)` from the upper/lower 16-bit words).
    pub fn runtime_version(&self) -> Result<(u16, u16), crate::status::NtStatus> {
        let mut raw: u32 = 0;
        let status = crate::status::NtStatus(unsafe { (self.version)(&mut raw) });
        status.into_result()?;
        let major = ((raw >> 16) & 0xFFFF) as u16;
        let minor = (raw & 0xFFFF) as u16;
        Ok((major, minor))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_from_nonexistent_path_returns_dll_not_found() {
        let bogus = PathBuf::from(r"C:\__nonexistent_winfsp_dir__\winfsp-x64.dll");
        match WinFspApi::load_from_path(&bogus) {
            Err(LoadError::DllNotFound(p)) => assert_eq!(p, bogus),
            other => panic!("expected DllNotFound, got {:?}", other.err()),
        }
    }

    #[test]
    fn load_system_winfsp_if_installed() {
        if let Ok(api) = winfsp_api() {
            let (major, minor) = api.runtime_version().expect("FspVersion succeeded");
            assert!(major >= 1, "unexpected WinFsp major version: {major}.{minor}");

            let nt = unsafe { (api.nt_status_from_win32)(2) }; // ERROR_FILE_NOT_FOUND
            assert_eq!(nt, crate::status::NtStatus::OBJECT_NAME_NOT_FOUND.0);
        }
    }
}
