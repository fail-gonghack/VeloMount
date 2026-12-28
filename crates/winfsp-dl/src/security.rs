// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Default self-relative Windows Security Descriptor generation and WinFsp buffer negotiation.

use core::ffi::c_void;
use std::sync::OnceLock;

use crate::status::NtStatus;
use crate::win32;

/// Fallback restrictive SDDL (used only if querying the current process user SID fails).
/// Grants Full Access strictly to SYSTEM and local Administrators — NEVER Everyone (`WD`) or
/// Authenticated Users (`AU`).
const FALLBACK_ADMIN_ONLY_SDDL: &str = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)\0";

static DEFAULT_SD: OnceLock<Vec<u8>> = OnceLock::new();

/// Returns a cached, valid self-relative `SECURITY_DESCRIPTOR` granting Full Access strictly to
/// `SYSTEM`, local `Administrators`, and the **current mounting Windows user's SID** (preventing
/// cross-user access through machine-global `WinFsp.Net` MUP UNC paths on shared PCs/RDS).
pub fn default_security_descriptor() -> &'static [u8] {
    DEFAULT_SD.get_or_init(build_default_sd).as_slice()
}

fn build_default_sd() -> Vec<u8> {
    let sddl_string = match win32::current_user_sid_string() {
        Some(sid) => format!("O:{sid}G:{sid}D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{sid})\0"),
        None => String::from(FALLBACK_ADMIN_ONLY_SDDL),
    };
    let wide_sddl: Vec<u16> = sddl_string.encode_utf16().collect();
    let mut sd_ptr: *mut c_void = core::ptr::null_mut();
    let mut sd_len: u32 = 0;

    let ok = unsafe {
        win32::ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            win32::SDDL_REVISION_1,
            &mut sd_ptr,
            &mut sd_len,
        )
    };
    assert!(
        ok != 0 && !sd_ptr.is_null() && sd_len >= 20,
        "ConvertStringSecurityDescriptorToSecurityDescriptorW failed"
    );

    struct LocalGuard(*mut c_void);
    impl Drop for LocalGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    win32::LocalFree(self.0);
                }
            }
        }
    }
    let _guard = LocalGuard(sd_ptr);

    unsafe { core::slice::from_raw_parts(sd_ptr as *const u8, sd_len as usize) }.to_vec()
}

/// Copies a self-relative `SECURITY_DESCRIPTOR` into WinFsp's caller buffer following
/// the `STATUS_BUFFER_OVERFLOW` resize protocol expected by `GetSecurityByName` and `GetSecurity`.
///
/// # Safety
/// - If `io_size` is non-null, it must be a valid readable and writable `*mut usize`.
/// - If `out_buf` is non-null and `*io_size >= src.len()`, `out_buf` must be writable for `src.len()` bytes.
pub(crate) unsafe fn write_security_descriptor(
    src: &[u8],
    out_buf: *mut c_void,
    io_size: *mut usize,
) -> NtStatus {
    if io_size.is_null() {
        return NtStatus::SUCCESS;
    }

    let capacity = unsafe { *io_size };
    unsafe {
        *io_size = src.len();
    }

    if capacity < src.len() {
        // WinFsp requires STATUS_BUFFER_OVERFLOW (0x80000005), NOT STATUS_BUFFER_TOO_SMALL,
        // to trigger automatic buffer reallocation and retry.
        return NtStatus::BUFFER_OVERFLOW;
    }

    if !out_buf.is_null() && !src.is_empty() {
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), out_buf as *mut u8, src.len());
        }
    }

    NtStatus::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_sd_is_valid_self_relative_descriptor() {
        let sd = default_security_descriptor();
        assert!(sd.len() >= 20, "SD too short: {}", sd.len());
        // Byte 0 is SECURITY_DESCRIPTOR_REVISION (1)
        assert_eq!(sd[0], 1);
        // Bytes 2..4 hold SECURITY_DESCRIPTOR_CONTROL; bit 0x8000 is SE_SELF_RELATIVE
        let control = u16::from_le_bytes([sd[2], sd[3]]);
        assert_ne!(control & 0x8000, 0, "expected SE_SELF_RELATIVE flag");
    }

    #[test]
    fn security_descriptor_buffer_negotiation_protocol() {
        let sd = default_security_descriptor();

        // 1. Null size pointer -> immediate SUCCESS (attribute-only lookup)
        let st_null =
            unsafe { write_security_descriptor(sd, core::ptr::null_mut(), core::ptr::null_mut()) };
        assert_eq!(st_null, NtStatus::SUCCESS);

        // 2. Undersized buffer -> STATUS_BUFFER_OVERFLOW + required size populated
        let mut size = 4usize;
        let mut small = [0u8; 4];
        let st_small =
            unsafe { write_security_descriptor(sd, small.as_mut_ptr() as *mut c_void, &mut size) };
        assert_eq!(st_small, NtStatus::BUFFER_OVERFLOW);
        assert_eq!(size, sd.len());

        // 3. Exact buffer -> STATUS_SUCCESS + full bytes copied
        let mut exact = vec![0u8; size];
        let st_ok =
            unsafe { write_security_descriptor(sd, exact.as_mut_ptr() as *mut c_void, &mut size) };
        assert_eq!(st_ok, NtStatus::SUCCESS);
        assert_eq!(exact, sd);
    }

    #[test]
    fn default_sd_restricts_access_to_current_user_and_excludes_everyone() {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;

        let user_sid = win32::current_user_sid_string().expect("must resolve current Windows user SID");
        assert!(user_sid.starts_with("S-1-"), "unexpected SID: {user_sid}");

        let sd = default_security_descriptor();
        let mut sddl_ptr: *mut u16 = core::ptr::null_mut();
        let mut sddl_len: u32 = 0;
        let ok = unsafe {
            win32::ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd.as_ptr() as *const c_void,
                win32::SDDL_REVISION_1,
                win32::OWNER_SECURITY_INFORMATION
                    | win32::GROUP_SECURITY_INFORMATION
                    | win32::DACL_SECURITY_INFORMATION,
                &mut sddl_ptr,
                &mut sddl_len,
            )
        };
        assert!(ok != 0 && !sddl_ptr.is_null() && sddl_len > 0);
        let slice = unsafe { core::slice::from_raw_parts(sddl_ptr, sddl_len as usize) };
        let nul = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        let rendered = OsString::from_wide(&slice[..nul]).to_string_lossy().into_owned();
        unsafe {
            win32::LocalFree(sddl_ptr as *mut c_void);
        }

        // Windows `ConvertSecurityDescriptorToStringSecurityDescriptorW` canonicalizes well-known
        // built-in RIDs into 2-letter SDDL aliases: built-in local Administrator (`...-500`, such
        // as GitHub Actions `windows-latest` runners) renders as `LA`, Guest (`...-501`) as `LG`,
        // and LocalSystem (`S-1-5-18`) as `SY`.
        let expected_user_ace = if user_sid.ends_with("-500") {
            String::from(";;;LA)")
        } else if user_sid.ends_with("-501") {
            String::from(";;;LG)")
        } else if user_sid == "S-1-5-18" {
            String::from(";;;SY)")
        } else {
            format!(";;;{user_sid})")
        };
        assert!(
            rendered.contains(&expected_user_ace) || rendered.contains(&format!(";;;{user_sid})")),
            "SDDL must grant access to current user SID {user_sid} (or alias {expected_user_ace}), got: {rendered}"
        );
        assert!(
            !rendered.contains(";;;WD)"),
            "SDDL must NEVER grant Everyone (WD) access: {rendered}"
        );
        assert!(
            !rendered.contains(";;;AU)"),
            "SDDL must NEVER grant Authenticated Users (AU) access: {rendered}"
        );
    }
}
