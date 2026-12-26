// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Per-user Windows Explorer custom drive icon registration & automatic cleanup.
//!
//! Uses `HKCU\Software\Classes\Applications\Explorer.exe\Drives\<Letter>\DefaultIcon`
//! (requires no Administrator privileges) to display VeloMount's embedded logo on mounted
//! drives in File Explorer, overriding any stale third-party drive-letter entries left behind
//! on the same drive letter.
//!
//! Safety & hygiene guarantees:
//! - Only registers icons for single ASCII drive letters (`A:`..`Z:`); never touches folder mount points.
//! - Verifies via `ExtractIconExW` that the current executable embeds at least one icon resource before registering.
//! - Tags keys with `VeloMountOwner = <icon_spec>` (`REG_SZ`) and checks ownership before deleting on unmount,
//!   so another application's concurrent override is never clobbered.
//! - Rolls back pre-registered keys cleanly if mounting fails.
//! - Self-heals orphaned `VeloMountOwner` entries on next startup if a previous run terminated abnormally.

use core::ffi::c_void;
use core::mem::size_of;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;

use crate::win32_ui::{
    to_wide, ExtractIconExW, GetLogicalDrives, RegCloseKey, RegCreateKeyExW, RegDeleteKeyW,
    RegDeleteValueW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    SHChangeNotify, DELETE, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, HKEY_CURRENT_USER, KEY_READ,
    KEY_SET_VALUE, KEY_WRITE, REG_SZ, SHCNE_ASSOCCHANGED, SHCNE_UPDATEITEM, SHCNF_FLUSHNOWAIT,
    SHCNF_IDLIST, SHCNF_PATHW,
};

const EXPLORER_DRIVES_REG_BASE: &str = r"Software\Classes\Applications\Explorer.exe\Drives";
const DEFAULT_ICON_SUBKEY: &str = "DefaultIcon";
const OWNER_MARKER_VALUE: &str = "VeloMountOwner";
const APP_ICON_INDEX: i32 = 0;

/// Extracts an uppercase ASCII drive letter (`'A'..='Z'`) from a Windows drive mount point
/// such as `"Z:"`, `"z:"`, or `"Z:\\"`.
///
/// Returns `None` for auto-assignment (`"*"`), empty strings, UNC paths, or folder mount points
/// such as `r"C:\mnt\remote"` so we never overwrite a host volume's icon.
pub fn extract_drive_letter(mount_point: &str) -> Option<char> {
    let trimmed = mount_point.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Some((bytes[0] as char).to_ascii_uppercase());
    }
    if bytes.len() == 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return Some((bytes[0] as char).to_ascii_uppercase());
    }
    None
}

/// Returns `true` if `letter` (`'A'..='Z'`) is currently mounted in the OS drive bitmask.
pub fn is_drive_letter_in_use(letter: char) -> bool {
    let upper = letter.to_ascii_uppercase();
    if !upper.is_ascii_uppercase() {
        return false;
    }
    let idx = (upper as u8) - b'A';
    let mask = unsafe { GetLogicalDrives() };
    (mask & (1u32 << idx)) != 0
}

/// Formats an executable path and 0-based icon index into Windows `DefaultIcon` syntax
/// (`"C:\Path\To\velomount.exe",0`), stripping any `\\?\` verbatim prefix.
pub fn format_icon_location(exe_path: &Path, icon_index: i32) -> String {
    let raw = exe_path.to_string_lossy();
    let clean = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(norm) = raw.strip_prefix(r"\\?\") {
        norm.to_string()
    } else {
        raw.into_owned()
    };
    format!("\"{clean}\",{icon_index}")
}

/// Resolves `"<current_exe>",0` if the running executable embeds at least one icon resource.
pub fn resolve_current_exe_icon_spec() -> Option<String> {
    let exe = std::env::current_exe().ok()?;
    let wide = to_wide(&exe.to_string_lossy());
    let icon_count = unsafe {
        ExtractIconExW(
            wide.as_ptr(),
            -1,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
        )
    };
    if icon_count == 0 {
        return None;
    }
    Some(format_icon_location(&exe, APP_ICON_INDEX))
}

/// RAII guard owning VeloMount's custom File Explorer icon registration for one mounted drive letter.
///
/// - Call [`DriveIconGuard::register`] before or immediately after `FileSystemHost::mount`.
/// - Call [`DriveIconGuard::commit_and_notify`] once `mount` succeeds so Explorer immediately
///   refreshes the drive icon (invalidating any stale cached icon for that drive letter).
/// - If dropped **before** `commit_and_notify` (e.g. mount failed), restores any prior `(Default)`
///   value instead of deleting it.
/// - If dropped **after** `commit_and_notify` (normal unmount), removes our managed `DefaultIcon`
///   key (and the parent `<Letter>` key if empty) and notifies Explorer.
pub struct DriveIconGuard {
    base_reg_path: String,
    letter: char,
    icon_spec: String,
    previous_default: Option<String>,
    previous_owner: Option<String>,
    changed_from_previous: bool,
    committed: bool,
    notify_shell: bool,
}

impl DriveIconGuard {
    /// Registers VeloMount's embedded icon for `letter` under
    /// `HKCU\Software\Classes\Applications\Explorer.exe\Drives\<letter>\DefaultIcon`.
    ///
    /// Returns `None` if `letter` is invalid, the executable embeds no icon resource, or
    /// registry write fails.
    pub fn register(letter: char) -> Option<Self> {
        let icon_spec = resolve_current_exe_icon_spec()?;
        Self::register_in_base(EXPLORER_DRIVES_REG_BASE, letter, icon_spec, true)
    }

    fn register_in_base(
        base_reg_path: &str,
        letter: char,
        icon_spec: String,
        notify_shell: bool,
    ) -> Option<Self> {
        let upper = letter.to_ascii_uppercase();
        if !upper.is_ascii_uppercase() {
            return None;
        }

        let default_icon_path = format!(r"{base_reg_path}\{upper}\{DEFAULT_ICON_SUBKEY}");
        let previous_default = read_reg_sz(&default_icon_path, None);
        let previous_owner = read_reg_sz(&default_icon_path, Some(OWNER_MARKER_VALUE));

        if !write_managed_default_icon(&default_icon_path, &icon_spec) {
            return None;
        }

        let changed_from_previous = previous_default
            .as_deref()
            .is_none_or(|prev| !prev.eq_ignore_ascii_case(&icon_spec));

        Some(Self {
            base_reg_path: base_reg_path.to_string(),
            letter: upper,
            icon_spec,
            previous_default,
            previous_owner,
            changed_from_previous,
            committed: false,
            notify_shell,
        })
    }

    /// Marks the drive mount as active and notifies Windows Explorer to render the new icon.
    pub fn commit_and_notify(&mut self) {
        self.committed = true;
        if self.notify_shell {
            notify_explorer_drive_icon(self.letter, self.changed_from_previous);
        }
    }

    fn default_icon_key_path(&self) -> String {
        format!(
            r"{}\{}\{}",
            self.base_reg_path, self.letter, DEFAULT_ICON_SUBKEY
        )
    }

    fn cleanup_committed(&self) {
        let key_path = self.default_icon_key_path();
        let current_default = read_reg_sz(&key_path, None);
        let current_owner = read_reg_sz(&key_path, Some(OWNER_MARKER_VALUE));
        let owner_matches_ours = current_owner
            .as_deref()
            .is_some_and(|own| own.eq_ignore_ascii_case(&self.icon_spec));
        let default_matches_ours = current_default
            .as_deref()
            .is_some_and(|cur| cur.eq_ignore_ascii_case(&self.icon_spec));

        if owner_matches_ours && default_matches_ours {
            delete_default_icon_and_empty_letter(&self.base_reg_path, self.letter);
        } else if owner_matches_ours {
            // Another app overwrote (Default) while mounted: remove only our ownership marker.
            delete_reg_value(&key_path, OWNER_MARKER_VALUE);
        }

        if self.notify_shell {
            notify_explorer_drive_icon(self.letter, false);
        }
    }

    fn rollback_uncommitted(&self) {
        let key_path = self.default_icon_key_path();
        let current_default = read_reg_sz(&key_path, None);
        let matches_ours = current_default
            .as_deref()
            .is_some_and(|cur| cur.eq_ignore_ascii_case(&self.icon_spec));
        if !matches_ours {
            return;
        }

        if let Some(ref prev) = self.previous_default {
            let _ = write_reg_sz(&key_path, None, prev);
            if let Some(ref prev_owner) = self.previous_owner {
                let _ = write_reg_sz(&key_path, Some(OWNER_MARKER_VALUE), prev_owner);
            } else {
                delete_reg_value(&key_path, OWNER_MARKER_VALUE);
            }
        } else {
            delete_default_icon_and_empty_letter(&self.base_reg_path, self.letter);
        }
    }
}

impl Drop for DriveIconGuard {
    fn drop(&mut self) {
        if self.committed {
            self.cleanup_committed();
        } else {
            self.rollback_uncommitted();
        }
    }
}

/// Removes any orphaned `VeloMountOwner` drive icon entries left behind if a previous
/// VeloMount process crashed or was force-terminated while drives were mounted.
///
/// Must be called during single-instance startup before mounting profiles. Never removes
/// non-VeloMount entries or letters currently active in `GetLogicalDrives()`.
pub fn cleanup_stale_drive_icons() -> usize {
    let active_mask = unsafe { GetLogicalDrives() };
    cleanup_stale_in_base(EXPLORER_DRIVES_REG_BASE, active_mask, true)
}

fn cleanup_stale_in_base(base_reg_path: &str, active_drive_mask: u32, notify_shell: bool) -> usize {
    let subkeys = enum_subkey_names(base_reg_path);
    let mut cleaned = 0usize;

    for name in subkeys {
        if name.len() != 1 {
            continue;
        }
        let ch = name.as_bytes()[0] as char;
        if !ch.is_ascii_alphabetic() {
            continue;
        }
        let upper = ch.to_ascii_uppercase();
        let bit = 1u32 << ((upper as u8) - b'A');
        if (active_drive_mask & bit) != 0 {
            continue;
        }

        let key_path = format!(r"{base_reg_path}\{name}\{DEFAULT_ICON_SUBKEY}");
        let Some(owner) = read_reg_sz(&key_path, Some(OWNER_MARKER_VALUE)) else {
            continue;
        };

        let cur_default = read_reg_sz(&key_path, None);
        if cur_default
            .as_deref()
            .is_some_and(|cur| cur.eq_ignore_ascii_case(&owner))
        {
            if delete_default_icon_and_empty_letter(base_reg_path, upper) {
                cleaned += 1;
                if notify_shell {
                    notify_explorer_drive_icon(upper, false);
                }
            }
        } else {
            delete_reg_value(&key_path, OWNER_MARKER_VALUE);
        }
    }

    cleaned
}

fn notify_explorer_drive_icon(letter: char, invalidate_assoc_cache: bool) {
    unsafe {
        if invalidate_assoc_cache {
            SHChangeNotify(
                SHCNE_ASSOCCHANGED,
                SHCNF_IDLIST | SHCNF_FLUSHNOWAIT,
                core::ptr::null(),
                core::ptr::null(),
            );
        }
        let root = to_wide(&format!("{letter}:\\"));
        SHChangeNotify(
            SHCNE_UPDATEITEM,
            SHCNF_PATHW | SHCNF_FLUSHNOWAIT,
            root.as_ptr() as *const c_void,
            core::ptr::null(),
        );
    }
}

// ─── Minimal HKCU Registry Helpers ───────────────────────────────────────────

fn read_reg_sz(subkey_path: &str, value_name: Option<&str>) -> Option<String> {
    let subkey_w = to_wide(subkey_path);
    let val_w = value_name.map(to_wide);
    let val_ptr = val_w.as_ref().map_or(core::ptr::null(), |v| v.as_ptr());

    let mut hkey: isize = 0;
    let st = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if st != 0 || hkey == 0 {
        return None;
    }

    let mut reg_type: u32 = 0;
    let mut cb: u32 = 0;
    let q1 = unsafe {
        RegQueryValueExW(
            hkey,
            val_ptr,
            core::ptr::null_mut(),
            &mut reg_type,
            core::ptr::null_mut(),
            &mut cb,
        )
    };
    if q1 != 0 || reg_type != REG_SZ || cb == 0 {
        unsafe {
            RegCloseKey(hkey);
        }
        return None;
    }

    let mut buf = vec![0u16; (cb as usize).div_ceil(2)];
    let mut cb2 = (buf.len() * 2) as u32;
    let q2 = unsafe {
        RegQueryValueExW(
            hkey,
            val_ptr,
            core::ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr() as *mut u8,
            &mut cb2,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if q2 != 0 || reg_type != REG_SZ {
        return None;
    }
    let units = (cb2 as usize) / 2;
    let slice = &buf[..units.min(buf.len())];
    let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Some(OsString::from_wide(&slice[..len]).to_string_lossy().into_owned())
}

fn write_reg_sz(subkey_path: &str, value_name: Option<&str>, value: &str) -> bool {
    let subkey_w = to_wide(subkey_path);
    let val_name_w = value_name.map(to_wide);
    let val_name_ptr = val_name_w
        .as_ref()
        .map_or(core::ptr::null(), |v| v.as_ptr());

    let mut hkey: isize = 0;
    let mut disp: u32 = 0;
    let st = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            core::ptr::null(),
            0,
            KEY_SET_VALUE,
            core::ptr::null(),
            &mut hkey,
            &mut disp,
        )
    };
    if st != 0 || hkey == 0 {
        return false;
    }

    let val_w = to_wide(value);
    let byte_len = (val_w.len() * size_of::<u16>()) as u32;
    let ok = unsafe {
        RegSetValueExW(
            hkey,
            val_name_ptr,
            0,
            REG_SZ,
            val_w.as_ptr() as *const u8,
            byte_len,
        ) == 0
    };
    unsafe {
        RegCloseKey(hkey);
    }
    ok
}

fn write_managed_default_icon(subkey_path: &str, icon_spec: &str) -> bool {
    let subkey_w = to_wide(subkey_path);
    let mut hkey: isize = 0;
    let mut disp: u32 = 0;
    let st = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            core::ptr::null(),
            0,
            KEY_WRITE,
            core::ptr::null(),
            &mut hkey,
            &mut disp,
        )
    };
    if st != 0 || hkey == 0 {
        return false;
    }

    let icon_w = to_wide(icon_spec);
    let icon_bytes = (icon_w.len() * size_of::<u16>()) as u32;
    let ok_default = unsafe {
        RegSetValueExW(
            hkey,
            core::ptr::null(),
            0,
            REG_SZ,
            icon_w.as_ptr() as *const u8,
            icon_bytes,
        ) == 0
    };

    let marker_w = to_wide(OWNER_MARKER_VALUE);
    let ok_marker = unsafe {
        RegSetValueExW(
            hkey,
            marker_w.as_ptr(),
            0,
            REG_SZ,
            icon_w.as_ptr() as *const u8,
            icon_bytes,
        ) == 0
    };

    unsafe {
        RegCloseKey(hkey);
    }
    ok_default && ok_marker
}

fn delete_reg_value(subkey_path: &str, value_name: &str) {
    let subkey_w = to_wide(subkey_path);
    let val_w = to_wide(value_name);
    let mut hkey: isize = 0;
    let st =
        unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
    if st == 0 && hkey != 0 {
        unsafe {
            let _ = RegDeleteValueW(hkey, val_w.as_ptr());
            RegCloseKey(hkey);
        }
    }
}

fn delete_default_icon_and_empty_letter(base_reg_path: &str, letter: char) -> bool {
    let letter_path = format!(r"{base_reg_path}\{letter}");
    let letter_w = to_wide(&letter_path);
    let default_icon_w = to_wide(DEFAULT_ICON_SUBKEY);
    let mut h_letter: isize = 0;
    let st = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            letter_w.as_ptr(),
            0,
            KEY_READ | DELETE,
            &mut h_letter,
        )
    };
    if st != 0 || h_letter == 0 {
        return false;
    }

    let del_icon = unsafe { RegDeleteKeyW(h_letter, default_icon_w.as_ptr()) };
    unsafe {
        RegCloseKey(h_letter);
    }

    let deleted = del_icon == 0 || del_icon == ERROR_FILE_NOT_FOUND;

    // Best-effort removal of `<letter>` itself: `RegDeleteKeyW` only succeeds when no sibling
    // subkeys (such as `DefaultLabel`) remain under `<letter>`.
    let base_w = to_wide(base_reg_path);
    let letter_name_w = to_wide(&letter.to_string());
    let mut h_base: isize = 0;
    if unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            base_w.as_ptr(),
            0,
            KEY_READ | DELETE,
            &mut h_base,
        )
    } == 0
        && h_base != 0
    {
        unsafe {
            let _ = RegDeleteKeyW(h_base, letter_name_w.as_ptr());
            RegCloseKey(h_base);
        }
    }

    deleted
}

fn enum_subkey_names(base_reg_path: &str) -> Vec<String> {
    let base_w = to_wide(base_reg_path);
    let mut hkey: isize = 0;
    let st = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, base_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if st != 0 || hkey == 0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut idx: u32 = 0;
    loop {
        let mut name_buf = [0u16; 260];
        let mut name_len = name_buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                hkey,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        if rc == ERROR_NO_MORE_ITEMS {
            break;
        }
        if rc == 0 && name_len > 0 {
            let s = OsString::from_wide(&name_buf[..name_len as usize])
                .to_string_lossy()
                .into_owned();
            out.push(s);
        }
        idx += 1;
        if idx > 1024 {
            break;
        }
    }

    unsafe {
        RegCloseKey(hkey);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_KEY_SEQ: AtomicU64 = AtomicU64::new(1);

    fn unique_test_base() -> String {
        let pid = std::process::id();
        let seq = TEST_KEY_SEQ.fetch_add(1, Ordering::Relaxed);
        format!(r"Software\VeloMount\UnitTest_DriveIcons_{pid}_{seq}")
    }

    fn delete_key_recursive(path: &str) {
        for child in enum_subkey_names(path) {
            delete_key_recursive(&format!(r"{path}\{child}"));
        }
        if let Some((parent, leaf)) = path.rsplit_once('\\') {
            let parent_w = to_wide(parent);
            let leaf_w = to_wide(leaf);
            let mut h_parent: isize = 0;
            if unsafe {
                RegOpenKeyExW(
                    HKEY_CURRENT_USER,
                    parent_w.as_ptr(),
                    0,
                    KEY_READ | DELETE,
                    &mut h_parent,
                )
            } == 0
                && h_parent != 0
            {
                unsafe {
                    let _ = RegDeleteKeyW(h_parent, leaf_w.as_ptr());
                    RegCloseKey(h_parent);
                }
            }
        }
    }

    #[test]
    fn extract_drive_letter_accepts_only_single_drive_mount_points() {
        assert_eq!(extract_drive_letter("Z:"), Some('Z'));
        assert_eq!(extract_drive_letter("z:"), Some('Z'));
        assert_eq!(extract_drive_letter(" X:\\ "), Some('X'));
        assert_eq!(extract_drive_letter("y:/"), Some('Y'));
        assert_eq!(extract_drive_letter("*"), None);
        assert_eq!(extract_drive_letter(""), None);
        assert_eq!(extract_drive_letter(r"C:\mnt\velomount"), None);
        assert_eq!(extract_drive_letter(r"\\velomount\sftp"), None);
        assert_eq!(extract_drive_letter("1:"), None);
        assert_eq!(extract_drive_letter("ZZ:"), None);
    }

    #[test]
    fn format_icon_location_strips_verbatim_prefixes_and_quotes_path() {
        assert_eq!(
            format_icon_location(&PathBuf::from(r"C:\Program Files\VeloMount\velomount.exe"), 0),
            r#""C:\Program Files\VeloMount\velomount.exe",0"#
        );
        assert_eq!(
            format_icon_location(&PathBuf::from(r"\\?\D:\Tools\velomount.exe"), 0),
            r#""D:\Tools\velomount.exe",0"#
        );
        assert_eq!(
            format_icon_location(&PathBuf::from(r"\\?\UNC\srv\share\velomount.exe"), 0),
            r#""\\srv\share\velomount.exe",0"#
        );
    }

    #[test]
    fn guard_overrides_stale_third_party_icon_and_cleans_up_on_unmount() {
        let base = unique_test_base();
        let z_icon = format!(r"{base}\Z\DefaultIcon");
        assert!(write_reg_sz(
            &z_icon,
            None,
            r#""C:\Program Files\LegacyApp\legacy.exe",8"#
        ));

        {
            let mut guard = DriveIconGuard::register_in_base(
                &base,
                'z',
                r#""C:\Apps\VeloMount\velomount.exe",0"#.to_string(),
                false,
            )
            .expect("register_in_base should succeed");
            assert!(guard.changed_from_previous);
            assert_eq!(
                read_reg_sz(&z_icon, None).as_deref(),
                Some(r#""C:\Apps\VeloMount\velomount.exe",0"#)
            );
            assert_eq!(
                read_reg_sz(&z_icon, Some(OWNER_MARKER_VALUE)).as_deref(),
                Some(r#""C:\Apps\VeloMount\velomount.exe",0"#)
            );
            guard.commit_and_notify();
        }

        // After unmount drop, both DefaultIcon and empty Z subkey must be cleanly removed.
        assert_eq!(read_reg_sz(&z_icon, None), None);
        assert!(enum_subkey_names(&base).is_empty());

        delete_key_recursive(&base);
    }

    #[test]
    fn uncommitted_guard_rolls_back_previous_value_on_failed_mount() {
        let base = unique_test_base();
        let x_icon = format!(r"{base}\X\DefaultIcon");
        let prev = r#""C:\Custom\user.ico",0"#;
        assert!(write_reg_sz(&x_icon, None, prev));

        {
            let _guard = DriveIconGuard::register_in_base(
                &base,
                'X',
                r#""C:\Apps\VeloMount\velomount.exe",0"#.to_string(),
                false,
            )
            .expect("register_in_base should succeed");
            // Drop without calling commit_and_notify() (simulating mount error)
        }

        assert_eq!(read_reg_sz(&x_icon, None).as_deref(), Some(prev));
        assert_eq!(read_reg_sz(&x_icon, Some(OWNER_MARKER_VALUE)), None);

        delete_key_recursive(&base);
    }

    #[test]
    fn guard_preserves_concurrent_third_party_override_and_sibling_subkeys() {
        let base = unique_test_base();
        let y_icon = format!(r"{base}\Y\DefaultIcon");
        let y_label = format!(r"{base}\Y\DefaultLabel");
        assert!(write_reg_sz(&y_label, None, "MyCustomLabel"));

        // Case 1: Sibling subkey `DefaultLabel` must remain intact after removing `DefaultIcon`.
        {
            let mut guard = DriveIconGuard::register_in_base(
                &base,
                'Y',
                r#""C:\Apps\VeloMount\velomount.exe",0"#.to_string(),
                false,
            )
            .unwrap();
            guard.commit_and_notify();
        }
        assert_eq!(read_reg_sz(&y_icon, None), None);
        assert_eq!(read_reg_sz(&y_label, None).as_deref(), Some("MyCustomLabel"));

        // Case 2: If another app overwrites DefaultIcon while mounted, keep their icon on drop.
        {
            let mut guard = DriveIconGuard::register_in_base(
                &base,
                'Y',
                r#""C:\Apps\VeloMount\velomount.exe",0"#.to_string(),
                false,
            )
            .unwrap();
            guard.commit_and_notify();
            assert!(write_reg_sz(&y_icon, None, r#""C:\Other\other.exe",2"#));
        }
        assert_eq!(
            read_reg_sz(&y_icon, None).as_deref(),
            Some(r#""C:\Other\other.exe",2"#)
        );
        assert_eq!(read_reg_sz(&y_icon, Some(OWNER_MARKER_VALUE)), None);

        delete_key_recursive(&base);
    }

    #[test]
    fn stale_cleanup_removes_only_unmounted_velomount_orphans() {
        let base = unique_test_base();
        // Orphaned VeloMount entry on unmounted Z: (even with a custom-renamed exe) -> MUST be cleaned
        let z_icon = format!(r"{base}\Z\DefaultIcon");
        assert!(write_managed_default_icon(
            &z_icon,
            r#""C:\Apps\CustomMounter\custom.exe",0"#
        ));
        // Active VeloMount entry on currently-mounted Y: -> MUST be preserved
        let y_icon = format!(r"{base}\Y\DefaultIcon");
        assert!(write_managed_default_icon(
            &y_icon,
            r#""C:\Apps\VeloMount\velomount.exe",0"#
        ));
        // Unmanaged third-party entry on X: -> MUST be preserved
        let x_icon = format!(r"{base}\X\DefaultIcon");
        assert!(write_reg_sz(
            &x_icon,
            None,
            r#""C:\Program Files\OtherApp\other.exe",3"#
        ));

        let active_mask = 1u32 << (b'Y' - b'A');
        let cleaned = cleanup_stale_in_base(&base, active_mask, false);
        assert_eq!(cleaned, 1);
        assert_eq!(read_reg_sz(&z_icon, None), None);
        assert_eq!(
            read_reg_sz(&y_icon, None).as_deref(),
            Some(r#""C:\Apps\VeloMount\velomount.exe",0"#)
        );
        assert_eq!(
            read_reg_sz(&x_icon, None).as_deref(),
            Some(r#""C:\Program Files\OtherApp\other.exe",3"#)
        );

        delete_key_recursive(&base);
    }
}
