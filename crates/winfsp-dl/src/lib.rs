// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Clean-room dynamic-loading FFI bindings and safe Rust filesystem abstractions for the
//! WinFsp Native API (`FSP_FILE_SYSTEM_INTERFACE`).
//!
//! # Acknowledgments
//! WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos
//! (<https://github.com/winfsp/winfsp>)

#[cfg(not(windows))]
compile_error!("`winfsp-dl` only targets Windows.");

pub mod abi;
mod bridge;
pub mod dir;
pub mod fs;
pub mod host;
pub mod loader;
pub mod path;
pub mod security;
pub mod status;
pub mod win32;

pub use dir::{DirBuffer, DirBufferWriter, DirEntry, DirReadRequest};
pub use fs::{
    BasicInfoUpdate, CleanupFlags, CreateRequest, FileInfo, FileSystem, SecurityByName, VolumeInfo,
    WriteMode,
};
pub use host::{FileSystemHost, HostError, MountMode, MountOptions};
pub use loader::{find_winfsp_dll_path, winfsp_api, LoadError, WinFspApi, WINFSP_DLL_NAME};
pub use path::FspPath;
pub use security::default_security_descriptor;
pub use status::{FspResult, NtStatus};
pub use win32::{
    current_user_sid_string, disk_space_for_path, now_filetime, FILE_ATTRIBUTE_ARCHIVE,
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM,
    FILE_ATTRIBUTE_TEMPORARY, FILE_DELETE_ON_CLOSE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE,
    FILE_SEQUENTIAL_ONLY, FILE_WRITE_THROUGH, INVALID_FILE_ATTRIBUTES,
};
