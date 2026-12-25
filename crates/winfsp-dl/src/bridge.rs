// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! `extern "system" fn` C callback trampolines with `std::panic::catch_unwind` isolation.

use core::ffi::c_void;
use core::mem::size_of;
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::abi::{
    BOOLEAN, FSP_FILE_SYSTEM, FSP_FILE_SYSTEM_INTERFACE, FSP_FSCTL_DIR_INFO, FSP_FSCTL_FILE_INFO,
    FSP_FSCTL_VOLUME_INFO, FSP_FSCTL_VOLUME_LABEL_LEN, NTSTATUS,
};
use crate::dir::DirReadRequest;
use crate::fs::{BasicInfoUpdate, CleanupFlags, CreateRequest, FileSystem, VolumeInfo, WriteMode};
use crate::path::FspPath;
use crate::security::{default_security_descriptor, write_security_descriptor};
use crate::status::NtStatus;

/// Heap-pinned state stored inside `FSP_FILE_SYSTEM::user_context`.
pub(crate) struct HostContext<FS: FileSystem> {
    pub fs: FS,
    pub interface: FSP_FILE_SYSTEM_INTERFACE,
}

/// Builds a `FSP_FILE_SYSTEM_INTERFACE` dispatch table monomorphized for `FS`.
pub(crate) fn build_interface<FS: FileSystem>() -> FSP_FILE_SYSTEM_INTERFACE {
    FSP_FILE_SYSTEM_INTERFACE {
        get_volume_info: Some(cb_get_volume_info::<FS>),
        set_volume_label: Some(cb_set_volume_label::<FS>),
        get_security_by_name: Some(cb_get_security_by_name::<FS>),
        create: Some(cb_create::<FS>),
        open: Some(cb_open::<FS>),
        overwrite: Some(cb_overwrite::<FS>),
        cleanup: Some(cb_cleanup::<FS>),
        close: Some(cb_close::<FS>),
        read: Some(cb_read::<FS>),
        write: Some(cb_write::<FS>),
        flush: Some(cb_flush::<FS>),
        get_file_info: Some(cb_get_file_info::<FS>),
        set_basic_info: Some(cb_set_basic_info::<FS>),
        set_file_size: Some(cb_set_file_size::<FS>),
        can_delete: Some(cb_can_delete::<FS>),
        rename: Some(cb_rename::<FS>),
        get_security: Some(cb_get_security::<FS>),
        set_security: Some(cb_set_security::<FS>),
        read_directory: Some(cb_read_directory::<FS>),
        get_dir_info_by_name: if FS::SUPPORTS_GET_DIR_INFO_BY_NAME {
            Some(cb_get_dir_info_by_name::<FS>)
        } else {
            None
        },
        dispatcher_stopped: Some(cb_dispatcher_stopped::<FS>),
        ..FSP_FILE_SYSTEM_INTERFACE::default()
    }
}

#[inline]
fn catch_ntstatus<F>(op_name: &'static str, f: F) -> NTSTATUS
where
    F: FnOnce() -> NtStatus,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(status) => status.0,
        Err(_) => {
            eprintln!("[winfsp-dl] panic caught at FFI boundary in `{op_name}`; returning STATUS_INTERNAL_ERROR");
            NtStatus::INTERNAL_ERROR.0
        }
    }
}

#[inline]
fn catch_void<F>(op_name: &'static str, f: F)
where
    F: FnOnce(),
{
    if catch_unwind(AssertUnwindSafe(f)).is_err() {
        eprintln!("[winfsp-dl] panic caught at FFI boundary in `{op_name}`; suppressing unwind");
    }
}

#[inline]
unsafe fn host_fs<'a, FS: FileSystem>(raw_fs: *mut FSP_FILE_SYSTEM) -> Option<&'a FS> {
    if raw_fs.is_null() {
        return None;
    }
    let user_ctx = unsafe { (*raw_fs).user_context } as *const HostContext<FS>;
    if user_ctx.is_null() {
        return None;
    }
    Some(&unsafe { &*user_ctx }.fs)
}

#[inline]
unsafe fn file_ctx<'a, FS: FileSystem>(raw_ctx: *mut c_void) -> Option<&'a FS::FileContext> {
    if raw_ctx.is_null() {
        return None;
    }
    Some(unsafe { &*(raw_ctx as *const FS::FileContext) })
}

fn write_volume_info(src: &VolumeInfo, out: &mut FSP_FSCTL_VOLUME_INFO) {
    *out = FSP_FSCTL_VOLUME_INFO::default();
    out.total_size = src.total_size;
    out.free_size = src.free_size;

    let mut len = 0usize;
    for unit in src.volume_label.encode_utf16() {
        if len >= FSP_FSCTL_VOLUME_LABEL_LEN {
            break;
        }
        out.volume_label[len] = unit;
        len += 1;
    }
    out.volume_label_length = (len * 2) as u16;
}

extern "system" fn cb_get_volume_info<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    out_vol: *mut FSP_FSCTL_VOLUME_INFO,
) -> NTSTATUS {
    catch_ntstatus("GetVolumeInfo", || {
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        if out_vol.is_null() {
            return NtStatus::INVALID_PARAMETER;
        }
        match fs.get_volume_info() {
            Ok(info) => {
                write_volume_info(&info, unsafe { &mut *out_vol });
                NtStatus::SUCCESS
            }
            Err(e) => e,
        }
    })
}

extern "system" fn cb_set_volume_label<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    volume_label: *const u16,
    out_vol: *mut FSP_FSCTL_VOLUME_INFO,
) -> NTSTATUS {
    catch_ntstatus("SetVolumeLabel", || {
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(label) = (unsafe { FspPath::from_pwstr(volume_label) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        if out_vol.is_null() {
            return NtStatus::INVALID_PARAMETER;
        }
        match fs.set_volume_label(&label) {
            Ok(info) => {
                write_volume_info(&info, unsafe { &mut *out_vol });
                NtStatus::SUCCESS
            }
            Err(e) => e,
        }
    })
}

extern "system" fn cb_get_security_by_name<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    file_name: *const u16,
    out_attributes: *mut u32,
    security_descriptor: *mut c_void,
    io_sd_size: *mut usize,
) -> NTSTATUS {
    catch_ntstatus("GetSecurityByName", || {
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(path) = (unsafe { FspPath::from_pwstr(file_name) }) else {
            return NtStatus::INVALID_PARAMETER;
        };

        match fs.get_security_by_name(&path) {
            Ok(res) => {
                if !out_attributes.is_null() {
                    unsafe {
                        *out_attributes = res.file_attributes;
                    }
                }
                let sd_bytes: &[u8] = match &res.security_descriptor {
                    Some(cow) => cow.as_ref(),
                    None => default_security_descriptor(),
                };
                unsafe { write_security_descriptor(sd_bytes, security_descriptor, io_sd_size) }
            }
            Err(e) => e,
        }
    })
}

extern "system" fn cb_create<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    file_name: *const u16,
    create_options: u32,
    granted_access: u32,
    file_attributes: u32,
    _security_descriptor: *mut c_void,
    allocation_size: u64,
    out_file_context: *mut *mut c_void,
    out_file_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    catch_ntstatus("Create", || {
        if !out_file_context.is_null() {
            unsafe {
                *out_file_context = core::ptr::null_mut();
            }
        }
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(path) = (unsafe { FspPath::from_pwstr(file_name) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        if out_file_context.is_null() || out_file_info.is_null() {
            return NtStatus::INVALID_PARAMETER;
        }

        let req = CreateRequest {
            create_options,
            granted_access,
            file_attributes,
            allocation_size,
            security_descriptor: None,
        };

        match fs.create(&path, req) {
            Ok((ctx, info)) => {
                unsafe {
                    *out_file_info = info;
                    *out_file_context = Box::into_raw(Box::new(ctx)) as *mut c_void;
                }
                NtStatus::SUCCESS
            }
            Err(e) => e,
        }
    })
}

extern "system" fn cb_open<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    file_name: *const u16,
    create_options: u32,
    granted_access: u32,
    out_file_context: *mut *mut c_void,
    out_file_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    catch_ntstatus("Open", || {
        if !out_file_context.is_null() {
            unsafe {
                *out_file_context = core::ptr::null_mut();
            }
        }
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(path) = (unsafe { FspPath::from_pwstr(file_name) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        if out_file_context.is_null() || out_file_info.is_null() {
            return NtStatus::INVALID_PARAMETER;
        }

        match fs.open(&path, create_options, granted_access) {
            Ok((ctx, info)) => {
                unsafe {
                    *out_file_info = info;
                    *out_file_context = Box::into_raw(Box::new(ctx)) as *mut c_void;
                }
                NtStatus::SUCCESS
            }
            Err(e) => e,
        }
    })
}

extern "system" fn cb_overwrite<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    raw_ctx: *mut c_void,
    file_attributes: u32,
    replace_file_attributes: BOOLEAN,
    allocation_size: u64,
    out_file_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    catch_ntstatus("Overwrite", || {
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(ctx) = (unsafe { file_ctx::<FS>(raw_ctx) }) else {
            return NtStatus::INVALID_HANDLE;
        };
        if out_file_info.is_null() {
            return NtStatus::INVALID_PARAMETER;
        }

        match fs.overwrite(
            ctx,
            file_attributes,
            replace_file_attributes != 0,
            allocation_size,
        ) {
            Ok(info) => {
                unsafe {
                    *out_file_info = info;
                }
                NtStatus::SUCCESS
            }
            Err(e) => e,
        }
    })
}

extern "system" fn cb_cleanup<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    raw_ctx: *mut c_void,
    file_name: *const u16,
    flags: u32,
) {
    catch_void("Cleanup", || {
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return;
        };
        let Some(ctx) = (unsafe { file_ctx::<FS>(raw_ctx) }) else {
            return;
        };
        let opt_path = unsafe { FspPath::from_pwstr(file_name) };
        fs.cleanup(ctx, opt_path.as_ref(), CleanupFlags::from_bits_retain(flags));
    });
}

extern "system" fn cb_close<FS: FileSystem>(raw_fs: *mut FSP_FILE_SYSTEM, raw_ctx: *mut c_void) {
    if raw_ctx.is_null() {
        return;
    }
    // Always reclaim the boxed FileContext first so even a panic inside `fs.close` cannot leak it.
    let boxed_ctx = unsafe { Box::from_raw(raw_ctx as *mut FS::FileContext) };
    catch_void("Close", || {
        if let Some(fs) = unsafe { host_fs::<FS>(raw_fs) } {
            fs.close(*boxed_ctx);
        }
    });
}

extern "system" fn cb_read<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    raw_ctx: *mut c_void,
    buffer: *mut c_void,
    offset: u64,
    length: u32,
    out_bytes_transferred: *mut u32,
) -> NTSTATUS {
    catch_ntstatus("Read", || {
        if !out_bytes_transferred.is_null() {
            unsafe {
                *out_bytes_transferred = 0;
            }
        }
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(ctx) = (unsafe { file_ctx::<FS>(raw_ctx) }) else {
            return NtStatus::INVALID_HANDLE;
        };
        if out_bytes_transferred.is_null() {
            return NtStatus::INVALID_PARAMETER;
        }
        if length == 0 {
            return NtStatus::SUCCESS;
        }
        if buffer.is_null() {
            return NtStatus::INVALID_PARAMETER;
        }

        let buf_slice = unsafe { core::slice::from_raw_parts_mut(buffer as *mut u8, length as usize) };
        match fs.read(ctx, offset, buf_slice) {
            Ok(0) => NtStatus::END_OF_FILE,
            Ok(n) => {
                let clamped = n.min(length as usize) as u32;
                unsafe {
                    *out_bytes_transferred = clamped;
                }
                NtStatus::SUCCESS
            }
            Err(e) => e,
        }
    })
}

extern "system" fn cb_write<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    raw_ctx: *mut c_void,
    buffer: *const c_void,
    offset: u64,
    length: u32,
    write_to_eof: BOOLEAN,
    constrained_io: BOOLEAN,
    out_bytes_transferred: *mut u32,
    out_file_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    catch_ntstatus("Write", || {
        if !out_bytes_transferred.is_null() {
            unsafe {
                *out_bytes_transferred = 0;
            }
        }
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(ctx) = (unsafe { file_ctx::<FS>(raw_ctx) }) else {
            return NtStatus::INVALID_HANDLE;
        };
        if out_bytes_transferred.is_null() || out_file_info.is_null() {
            return NtStatus::INVALID_PARAMETER;
        }
        let buf_slice: &[u8] = if length == 0 {
            &[]
        } else if buffer.is_null() {
            return NtStatus::INVALID_PARAMETER;
        } else {
            unsafe { core::slice::from_raw_parts(buffer as *const u8, length as usize) }
        };

        let mode = WriteMode {
            offset,
            write_to_eof: write_to_eof != 0,
            constrained_io: constrained_io != 0,
        };
        match fs.write(ctx, mode, buf_slice) {
            Ok((n, info)) => {
                unsafe {
                    *out_bytes_transferred = n.min(length as usize) as u32;
                    *out_file_info = info;
                }
                NtStatus::SUCCESS
            }
            Err(e) => e,
        }
    })
}

extern "system" fn cb_flush<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    raw_ctx: *mut c_void,
    out_file_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    catch_ntstatus("Flush", || {
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let opt_ctx = unsafe { file_ctx::<FS>(raw_ctx) };
        match fs.flush(opt_ctx) {
            Ok(Some(info)) => {
                if !out_file_info.is_null() {
                    unsafe {
                        *out_file_info = info;
                    }
                }
                NtStatus::SUCCESS
            }
            Ok(None) => {
                if let (Some(ctx), false) = (opt_ctx, out_file_info.is_null()) {
                    if let Ok(info) = fs.get_file_info(ctx) {
                        unsafe {
                            *out_file_info = info;
                        }
                    }
                }
                NtStatus::SUCCESS
            }
            Err(e) => e,
        }
    })
}

extern "system" fn cb_get_file_info<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    raw_ctx: *mut c_void,
    out_file_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    catch_ntstatus("GetFileInfo", || {
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(ctx) = (unsafe { file_ctx::<FS>(raw_ctx) }) else {
            return NtStatus::INVALID_HANDLE;
        };
        if out_file_info.is_null() {
            return NtStatus::INVALID_PARAMETER;
        }
        match fs.get_file_info(ctx) {
            Ok(info) => {
                unsafe {
                    *out_file_info = info;
                }
                NtStatus::SUCCESS
            }
            Err(e) => e,
        }
    })
}

extern "system" fn cb_set_basic_info<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    raw_ctx: *mut c_void,
    file_attributes: u32,
    creation_time: u64,
    last_access_time: u64,
    last_write_time: u64,
    change_time: u64,
    out_file_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    catch_ntstatus("SetBasicInfo", || {
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(ctx) = (unsafe { file_ctx::<FS>(raw_ctx) }) else {
            return NtStatus::INVALID_HANDLE;
        };
        if out_file_info.is_null() {
            return NtStatus::INVALID_PARAMETER;
        }

        let update = BasicInfoUpdate::from_raw(
            file_attributes,
            creation_time,
            last_access_time,
            last_write_time,
            change_time,
        );
        match fs.set_basic_info(ctx, update) {
            Ok(info) => {
                unsafe {
                    *out_file_info = info;
                }
                NtStatus::SUCCESS
            }
            Err(e) => e,
        }
    })
}

extern "system" fn cb_set_file_size<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    raw_ctx: *mut c_void,
    new_size: u64,
    set_allocation_size: BOOLEAN,
    out_file_info: *mut FSP_FSCTL_FILE_INFO,
) -> NTSTATUS {
    catch_ntstatus("SetFileSize", || {
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(ctx) = (unsafe { file_ctx::<FS>(raw_ctx) }) else {
            return NtStatus::INVALID_HANDLE;
        };
        if out_file_info.is_null() {
            return NtStatus::INVALID_PARAMETER;
        }
        match fs.set_file_size(ctx, new_size, set_allocation_size != 0) {
            Ok(info) => {
                unsafe {
                    *out_file_info = info;
                }
                NtStatus::SUCCESS
            }
            Err(e) => e,
        }
    })
}

extern "system" fn cb_can_delete<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    raw_ctx: *mut c_void,
    file_name: *const u16,
) -> NTSTATUS {
    catch_ntstatus("CanDelete", || {
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(ctx) = (unsafe { file_ctx::<FS>(raw_ctx) }) else {
            return NtStatus::INVALID_HANDLE;
        };
        let Some(path) = (unsafe { FspPath::from_pwstr(file_name) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        match fs.can_delete(ctx, &path) {
            Ok(()) => NtStatus::SUCCESS,
            Err(e) => e,
        }
    })
}

extern "system" fn cb_rename<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    raw_ctx: *mut c_void,
    file_name: *const u16,
    new_file_name: *const u16,
    replace_if_exists: BOOLEAN,
) -> NTSTATUS {
    catch_ntstatus("Rename", || {
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(ctx) = (unsafe { file_ctx::<FS>(raw_ctx) }) else {
            return NtStatus::INVALID_HANDLE;
        };
        let Some(old_path) = (unsafe { FspPath::from_pwstr(file_name) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(new_path) = (unsafe { FspPath::from_pwstr(new_file_name) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        match fs.rename(ctx, &old_path, &new_path, replace_if_exists != 0) {
            Ok(()) => NtStatus::SUCCESS,
            Err(e) => e,
        }
    })
}

extern "system" fn cb_get_security<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    raw_ctx: *mut c_void,
    security_descriptor: *mut c_void,
    io_sd_size: *mut usize,
) -> NTSTATUS {
    catch_ntstatus("GetSecurity", || {
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(ctx) = (unsafe { file_ctx::<FS>(raw_ctx) }) else {
            return NtStatus::INVALID_HANDLE;
        };
        match fs.get_security(ctx) {
            Ok(Some(custom_sd)) => unsafe {
                write_security_descriptor(&custom_sd, security_descriptor, io_sd_size)
            },
            Ok(None) => unsafe {
                write_security_descriptor(
                    default_security_descriptor(),
                    security_descriptor,
                    io_sd_size,
                )
            },
            Err(e) => e,
        }
    })
}

extern "system" fn cb_set_security<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    raw_ctx: *mut c_void,
    security_information: u32,
    modification_descriptor: *mut c_void,
) -> NTSTATUS {
    catch_ntstatus("SetSecurity", || {
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(ctx) = (unsafe { file_ctx::<FS>(raw_ctx) }) else {
            return NtStatus::INVALID_HANDLE;
        };
        let _ = modification_descriptor;
        match fs.set_security(ctx, security_information, &[]) {
            Ok(()) => NtStatus::SUCCESS,
            Err(e) => e,
        }
    })
}

extern "system" fn cb_read_directory<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    raw_ctx: *mut c_void,
    pattern: *const u16,
    marker: *const u16,
    buffer: *mut c_void,
    length: u32,
    out_bytes_transferred: *mut u32,
) -> NTSTATUS {
    catch_ntstatus("ReadDirectory", || {
        if !out_bytes_transferred.is_null() {
            unsafe {
                *out_bytes_transferred = 0;
            }
        }
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(ctx) = (unsafe { file_ctx::<FS>(raw_ctx) }) else {
            return NtStatus::INVALID_HANDLE;
        };
        if buffer.is_null() || out_bytes_transferred.is_null() {
            return NtStatus::INVALID_PARAMETER;
        }

        let pat = unsafe { FspPath::from_pwstr(pattern) };
        let mrk = unsafe { FspPath::from_pwstr(marker) };
        let mut req = DirReadRequest::new(pat, mrk, marker, buffer, length);

        match fs.read_directory(ctx, &mut req) {
            Ok(bytes) => {
                unsafe {
                    *out_bytes_transferred = bytes;
                }
                NtStatus::SUCCESS
            }
            Err(e) => e,
        }
    })
}

extern "system" fn cb_get_dir_info_by_name<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    raw_ctx: *mut c_void,
    file_name: *const u16,
    out_dir_info: *mut FSP_FSCTL_DIR_INFO,
) -> NTSTATUS {
    catch_ntstatus("GetDirInfoByName", || {
        let Some(fs) = (unsafe { host_fs::<FS>(raw_fs) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        let Some(ctx) = (unsafe { file_ctx::<FS>(raw_ctx) }) else {
            return NtStatus::INVALID_HANDLE;
        };
        let Some(child_name) = (unsafe { FspPath::from_pwstr(file_name) }) else {
            return NtStatus::INVALID_PARAMETER;
        };
        if out_dir_info.is_null() {
            return NtStatus::INVALID_PARAMETER;
        }

        match fs.get_dir_info_by_name(ctx, &child_name) {
            Ok(entry) => {
                let name_u16 = entry.name_utf16();
                if name_u16.len() > 255 {
                    return NtStatus::OBJECT_NAME_INVALID;
                }
                let byte_size = size_of::<FSP_FSCTL_DIR_INFO>() + name_u16.len() * 2;
                unsafe {
                    (*out_dir_info).size = byte_size as u16;
                    (*out_dir_info).file_info = entry.file_info;
                    (*out_dir_info).padding = [0u8; 24];
                    let dst_name = (out_dir_info as *mut u8).add(size_of::<FSP_FSCTL_DIR_INFO>())
                        as *mut u16;
                    core::ptr::copy_nonoverlapping(name_u16.as_ptr(), dst_name, name_u16.len());
                }
                NtStatus::SUCCESS
            }
            Err(e) => e,
        }
    })
}

extern "system" fn cb_dispatcher_stopped<FS: FileSystem>(
    raw_fs: *mut FSP_FILE_SYSTEM,
    normally: BOOLEAN,
) {
    catch_void("DispatcherStopped", || {
        if let Some(fs) = unsafe { host_fs::<FS>(raw_fs) } {
            fs.on_dispatcher_stopped(normally != 0);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[test]
    fn catch_ntstatus_converts_panic_into_internal_error() {
        let rc = catch_ntstatus("TestPanicOp", || -> NtStatus {
            panic!("simulated callback panic");
        });
        assert_eq!(rc, NtStatus::INTERNAL_ERROR.0);
    }

    #[test]
    fn catch_void_suppresses_panic_and_close_frees_context() {
        struct DropTracker(Arc<AtomicBool>);
        impl Drop for DropTracker {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let raw = Box::into_raw(Box::new(DropTracker(dropped.clone()))) as *mut c_void;

        // Simulate cb_close reclaiming the Box even when body panics
        let boxed = unsafe { Box::from_raw(raw as *mut DropTracker) };
        catch_void("TestClosePanic", move || {
            let _owned = boxed;
            panic!("panic inside close");
        });

        assert!(dropped.load(Ordering::SeqCst), "FileContext must be dropped even on panic");
    }
}
