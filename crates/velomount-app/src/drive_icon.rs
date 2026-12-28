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

use crate::config::{DriveProfile, ProfileBackendKind};
use crate::win32_ui::{
    to_wide, ExtractIconExW, GetLogicalDrives, RegCloseKey, RegCreateKeyExW, RegDeleteKeyW,
    RegDeleteValueW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    SHChangeNotify, DELETE, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, HKEY_CURRENT_USER, KEY_READ,
    KEY_SET_VALUE, KEY_WRITE, REG_SZ, SHCNE_ASSOCCHANGED, SHCNE_UPDATEITEM, SHCNF_FLUSHNOWAIT,
    SHCNF_IDLIST, SHCNF_PATHW,
};

const EXPLORER_DRIVES_REG_BASE: &str = r"Software\Classes\Applications\Explorer.exe\Drives";
const EXPLORER_MOUNTPOINTS2_REG_BASE: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2";
const DEFAULT_ICON_SUBKEY: &str = "DefaultIcon";
const MOUNTPOINT_LABEL_VALUE: &str = "_LabelFromReg";
const OWNER_MARKER_VALUE: &str = "VeloMountOwner";

/// Total embedded `.ico` resources inside `velomount.exe` (`0` = app icon, `1..=12` = slim Win11 drive icons).
pub const EMBEDDED_ICON_TOTAL: u32 = 13;

pub const ICON_IDX_APP: i32 = 0;
pub const ICON_IDX_GDRIVE: i32 = 1;
pub const ICON_IDX_ONEDRIVE: i32 = 2;
pub const ICON_IDX_DROPBOX: i32 = 3;
pub const ICON_IDX_MEGA: i32 = 4;
pub const ICON_IDX_WEBDAV: i32 = 5;
pub const ICON_IDX_S3: i32 = 6;
pub const ICON_IDX_SFTP: i32 = 7;
pub const ICON_IDX_SMB: i32 = 8;
pub const ICON_IDX_NFS: i32 = 9;
pub const ICON_IDX_FTP: i32 = 10;
pub const ICON_IDX_HTTP: i32 = 11;
pub const ICON_IDX_LOCAL: i32 = 12;

fn contains_mega_brand_token(raw: &str) -> bool {
    if raw.contains("메가") {
        return true;
    }
    let lower = raw.to_ascii_lowercase();
    for token in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token == "mega" || token == "megacmd" || token == "megas4" {
            return true;
        }
    }
    false
}

fn profile_looks_like_mega(prof: &DriveProfile) -> bool {
    if contains_mega_brand_token(&prof.name) || contains_mega_brand_token(&prof.volume_label) {
        return true;
    }
    match prof.backend_kind {
        ProfileBackendKind::WebDav => {
            let ep = prof.webdav_endpoint.trim().to_ascii_lowercase();
            ep.contains("mega.nz")
                || ep.contains("mega.io")
                || ep.contains("127.0.0.1:4443")
                || ep.contains("localhost:4443")
        }
        ProfileBackendKind::S3 => {
            let ep = prof.s3_endpoint.trim().to_ascii_lowercase();
            ep.contains("mega.io") || ep.contains("megas4")
        }
        _ => false,
    }
}

/// Resolves the default 0-based embedded `.ico` resource index for a backend protocol kind
/// (`1..=12`, matching `build.rs` and `FluentCanvas::draw_protocol_tile`).
pub fn icon_index_for_backend_kind(kind: ProfileBackendKind) -> i32 {
    match kind {
        ProfileBackendKind::GoogleDrive => ICON_IDX_GDRIVE,
        ProfileBackendKind::OneDrive => ICON_IDX_ONEDRIVE,
        ProfileBackendKind::Dropbox => ICON_IDX_DROPBOX,
        ProfileBackendKind::WebDav => ICON_IDX_WEBDAV,
        ProfileBackendKind::S3 => ICON_IDX_S3,
        ProfileBackendKind::Sftp => ICON_IDX_SFTP,
        ProfileBackendKind::Smb => ICON_IDX_SMB,
        ProfileBackendKind::Nfs => ICON_IDX_NFS,
        ProfileBackendKind::Ftp => ICON_IDX_FTP,
        ProfileBackendKind::HttpDir => ICON_IDX_HTTP,
        ProfileBackendKind::LocalFolder => ICON_IDX_LOCAL,
    }
}

/// Resolves the 0-based embedded `.ico` resource index for `prof` (`1..=12`, matching `build.rs`).
/// Automatically applies the MEGA Crimson Red drive icon when a WebDAV (`MEGAcmd`) or S3 (`MEGA S4`)
/// profile targets MEGA.
pub fn icon_index_for_profile(prof: &DriveProfile) -> i32 {
    match prof.backend_kind {
        ProfileBackendKind::WebDav | ProfileBackendKind::S3 if profile_looks_like_mega(prof) => {
            ICON_IDX_MEGA
        }
        kind => icon_index_for_backend_kind(kind),
    }
}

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

/// Returns the number of embedded icon resources in the currently running executable.
pub fn embedded_icon_count() -> u32 {
    let Ok(exe) = std::env::current_exe() else {
        return 0;
    };
    let wide = to_wide(&exe.to_string_lossy());
    unsafe {
        ExtractIconExW(
            wide.as_ptr(),
            -1,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
        )
    }
}

/// Resolves `"<current_exe>",<icon_index>` if the running executable embeds icon resources
/// (safely falling back to index `0` if `icon_index` is out of range).
pub fn resolve_current_exe_icon_spec_at(icon_index: i32) -> Option<String> {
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
    let idx = if icon_index >= 0 && (icon_index as u32) < icon_count {
        icon_index
    } else {
        ICON_IDX_APP
    };
    Some(format_icon_location(&exe, idx))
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
    /// Registers VeloMount's embedded drive icon (`icon_index`) for `letter` under
    /// `HKCU\Software\Classes\Applications\Explorer.exe\Drives\<letter>\DefaultIcon`.
    ///
    /// Returns `None` if `letter` is invalid, the executable embeds no icon resource, or
    /// registry write fails.
    pub fn register(letter: char, icon_index: i32) -> Option<Self> {
        let icon_spec = resolve_current_exe_icon_spec_at(icon_index)?;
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

/// Computes the clean, human-readable Windows Explorer display label for `prof`
/// (registered via `MountPoints2\_LabelFromReg` so Explorer shows `Microsoft OneDrive (Y:)`
/// on a single line instead of wrapping `Microsoft_OneDrive(\\velo-xxxxxx) (Y:)` and clipping
/// the capacity text below the bar).
pub fn preferred_explorer_label(prof: &DriveProfile) -> String {
    let vol = prof.volume_label.trim();
    let raw = if !vol.is_empty() && !vol.eq_ignore_ascii_case("VeloDrive") {
        vol
    } else if !prof.name.trim().is_empty() {
        prof.name.trim()
    } else {
        "VeloDrive"
    };
    let mut cleaned = String::with_capacity(raw.len().min(64));
    for ch in raw.chars() {
        if ch.is_control() {
            continue;
        }
        cleaned.push(ch);
        if cleaned.chars().count() >= 48 {
            break;
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        String::from("VeloDrive")
    } else {
        trimmed.to_string()
    }
}

/// Formats a WinFsp UNC `(server, share)` pair into the Windows `MountPoints2` subkey name
/// (`"##<server>#<share>"`), rejecting empty or invalid segments.
pub fn format_mountpoints2_key_name(unc_server: &str, share_tag: &str) -> Option<String> {
    let srv = unc_server.trim().trim_matches('\\');
    let shr = share_tag.trim().trim_matches('\\');
    if srv.is_empty()
        || shr.is_empty()
        || srv.contains('\\')
        || shr.contains('\\')
        || srv.contains('#')
        || shr.contains('#')
    {
        return None;
    }
    Some(format!("##{srv}#{shr}"))
}

/// RAII guard owning a clean per-user Windows Explorer display label (`_LabelFromReg`) under
/// `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\##<server>#<share>`.
///
/// Prevents long `ShareName(\\velo-xxxxxx) (Y:)` strings from wrapping onto two lines in
/// Windows 11 File Explorer Tile view (which causes Explorer to clip the storage capacity line
/// underneath the progress bar). Preserves manual user renames and cleans up cleanly on unmount.
pub struct DriveLabelGuard {
    base_reg_path: String,
    key_name: String,
    label: String,
    mounted_letter: Option<char>,
    committed: bool,
    notify_shell: bool,
}

impl DriveLabelGuard {
    /// Registers `_LabelFromReg = label` for the WinFsp UNC mount `(unc_server, share_tag)`.
    /// Respects any pre-existing user-customized `_LabelFromReg` that lacks our `VeloMountOwner` tag.
    pub fn register(unc_server: &str, share_tag: &str, label: &str) -> Option<Self> {
        let key_name = format_mountpoints2_key_name(unc_server, share_tag)?;
        Self::register_in_base(EXPLORER_MOUNTPOINTS2_REG_BASE, key_name, label, true)
    }

    fn register_in_base(
        base_reg_path: &str,
        key_name: String,
        label: &str,
        notify_shell: bool,
    ) -> Option<Self> {
        let clean = label.trim();
        if clean.is_empty() {
            return None;
        }
        let subkey_path = format!(r"{base_reg_path}\{key_name}");
        let existing_label = read_reg_sz(&subkey_path, Some(MOUNTPOINT_LABEL_VALUE));
        let existing_owner = read_reg_sz(&subkey_path, Some(OWNER_MARKER_VALUE));

        // Never overwrite a manual label the user explicitly set via Explorer "Rename".
        if existing_label.is_some() && existing_owner.is_none() {
            return None;
        }

        if !write_reg_sz(&subkey_path, Some(MOUNTPOINT_LABEL_VALUE), clean)
            || !write_reg_sz(&subkey_path, Some(OWNER_MARKER_VALUE), clean)
        {
            return None;
        }

        Some(Self {
            base_reg_path: base_reg_path.to_string(),
            key_name,
            label: clean.to_string(),
            mounted_letter: None,
            committed: false,
            notify_shell,
        })
    }

    /// Commits the label after `host.mount` succeeds and nudges Explorer to refresh the drive title.
    pub fn commit_and_notify(&mut self, letter: Option<char>) {
        self.committed = true;
        self.mounted_letter = letter;
        if self.notify_shell {
            if let Some(ch) = letter {
                notify_explorer_drive_icon(ch, false);
            }
        }
    }

    fn cleanup(&self) {
        let subkey_path = format!(r"{}\{}", self.base_reg_path, self.key_name);
        let cur_label = read_reg_sz(&subkey_path, Some(MOUNTPOINT_LABEL_VALUE));
        let cur_owner = read_reg_sz(&subkey_path, Some(OWNER_MARKER_VALUE));
        let owner_matches = cur_owner
            .as_deref()
            .is_some_and(|o| o.eq_ignore_ascii_case(&self.label));
        let label_matches = cur_label
            .as_deref()
            .is_some_and(|l| l.eq_ignore_ascii_case(&self.label));

        if owner_matches && label_matches {
            delete_reg_value(&subkey_path, MOUNTPOINT_LABEL_VALUE);
            delete_reg_value(&subkey_path, OWNER_MARKER_VALUE);
            try_delete_empty_subkey(&self.base_reg_path, &self.key_name);
        } else if owner_matches {
            // User manually renamed the drive while mounted: keep their label, drop our marker.
            delete_reg_value(&subkey_path, OWNER_MARKER_VALUE);
        }

        if self.committed && self.notify_shell {
            if let Some(ch) = self.mounted_letter {
                notify_explorer_drive_icon(ch, false);
            }
        }
    }
}

impl Drop for DriveLabelGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Removes orphaned `VeloMountOwner`-tagged `_LabelFromReg` entries under `MountPoints2\##velo-*`
/// left behind if a prior process terminated abnormally while drives were mounted.
pub fn cleanup_stale_drive_labels() -> usize {
    cleanup_stale_labels_in_base(EXPLORER_MOUNTPOINTS2_REG_BASE)
}

fn cleanup_stale_labels_in_base(base_reg_path: &str) -> usize {
    let mut cleaned = 0usize;
    for name in enum_subkey_names(base_reg_path) {
        let lower = name.to_ascii_lowercase();
        if !lower.starts_with("##velo-") && !lower.starts_with("##velomount#") {
            continue;
        }
        let subkey_path = format!(r"{base_reg_path}\{name}");
        let Some(owner) = read_reg_sz(&subkey_path, Some(OWNER_MARKER_VALUE)) else {
            continue;
        };
        let cur_label = read_reg_sz(&subkey_path, Some(MOUNTPOINT_LABEL_VALUE));
        if cur_label
            .as_deref()
            .is_some_and(|l| l.eq_ignore_ascii_case(&owner))
        {
            delete_reg_value(&subkey_path, MOUNTPOINT_LABEL_VALUE);
            delete_reg_value(&subkey_path, OWNER_MARKER_VALUE);
            try_delete_empty_subkey(base_reg_path, &name);
            cleaned += 1;
        } else {
            delete_reg_value(&subkey_path, OWNER_MARKER_VALUE);
        }
    }
    cleaned
}

fn try_delete_empty_subkey(base_reg_path: &str, subkey_name: &str) {
    let base_w = to_wide(base_reg_path);
    let child_w = to_wide(subkey_name);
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
            let _ = RegDeleteKeyW(h_base, child_w.as_ptr());
            RegCloseKey(h_base);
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

    #[test]
    fn icon_index_for_profile_maps_all_protocols_and_detects_mega() {
        use std::collections::HashSet;

        let all_kinds = [
            ProfileBackendKind::GoogleDrive,
            ProfileBackendKind::OneDrive,
            ProfileBackendKind::Dropbox,
            ProfileBackendKind::WebDav,
            ProfileBackendKind::S3,
            ProfileBackendKind::Sftp,
            ProfileBackendKind::Smb,
            ProfileBackendKind::Nfs,
            ProfileBackendKind::Ftp,
            ProfileBackendKind::HttpDir,
            ProfileBackendKind::LocalFolder,
        ];
        let mut seen = HashSet::new();
        for kind in all_kinds {
            let p = DriveProfile {
                name: format!("Test {kind:?}"),
                backend_kind: kind,
                ..DriveProfile::default()
            };
            let idx = icon_index_for_profile(&p);
            assert!(idx >= 1 && (idx as u32) < EMBEDDED_ICON_TOTAL);
            assert_ne!(idx, ICON_IDX_APP);
            assert_ne!(idx, ICON_IDX_MEGA);
            assert!(seen.insert(idx), "duplicate icon index {idx} for {kind:?}");
        }

        // MEGA auto-detection via MEGAcmd loopback port, Korean/English name, and MEGA S4 S3
        let mega_port = DriveProfile {
            name: String::from("Cloud WebDAV"),
            backend_kind: ProfileBackendKind::WebDav,
            webdav_endpoint: String::from("http://127.0.0.1:4443/abc123"),
            ..DriveProfile::default()
        };
        assert_eq!(icon_index_for_profile(&mega_port), ICON_IDX_MEGA);

        let mega_kr = DriveProfile {
            name: String::from("메가클라우드"),
            backend_kind: ProfileBackendKind::WebDav,
            webdav_endpoint: String::from("http://192.168.0.10:8080/dav"),
            ..DriveProfile::default()
        };
        assert_eq!(icon_index_for_profile(&mega_kr), ICON_IDX_MEGA);

        let mega_s4 = DriveProfile {
            name: String::from("Archive Bucket"),
            backend_kind: ProfileBackendKind::S3,
            s3_endpoint: String::from("https://s3.g.s4.mega.io"),
            ..DriveProfile::default()
        };
        assert_eq!(icon_index_for_profile(&mega_s4), ICON_IDX_MEGA);

        // Negative guard: unrelated word containing "mega" substring ("Omega") must stay WebDAV
        let omega = DriveProfile {
            name: String::from("Omega NAS"),
            backend_kind: ProfileBackendKind::WebDav,
            webdav_endpoint: String::from("https://nas.local:5006/dav"),
            ..DriveProfile::default()
        };
        assert_eq!(icon_index_for_profile(&omega), ICON_IDX_WEBDAV);
    }

    #[test]
    fn drive_label_guard_registers_preserves_user_renames_and_cleans_stale_entries() {
        let base = unique_test_base();
        let key_name = format_mountpoints2_key_name("velo-7ca2c4", "Microsoft_OneDrive")
            .expect("valid MountPoints2 key");
        assert_eq!(key_name, "##velo-7ca2c4#Microsoft_OneDrive");
        let full_path = format!(r"{base}\{key_name}");

        // 1. Normal mount & unmount lifecycle removes our managed _LabelFromReg
        {
            let mut guard = DriveLabelGuard::register_in_base(
                &base,
                key_name.clone(),
                "Microsoft OneDrive",
                false,
            )
            .expect("register label guard");
            assert_eq!(
                read_reg_sz(&full_path, Some(MOUNTPOINT_LABEL_VALUE)).as_deref(),
                Some("Microsoft OneDrive")
            );
            guard.commit_and_notify(Some('Y'));
        }
        assert_eq!(read_reg_sz(&full_path, Some(MOUNTPOINT_LABEL_VALUE)), None);

        // 2. Manual user rename while mounted is preserved on unmount
        {
            let mut guard = DriveLabelGuard::register_in_base(
                &base,
                key_name.clone(),
                "Microsoft OneDrive",
                false,
            )
            .unwrap();
            guard.commit_and_notify(Some('Y'));
            assert!(write_reg_sz(&full_path, Some(MOUNTPOINT_LABEL_VALUE), "My Work Cloud"));
        }
        assert_eq!(
            read_reg_sz(&full_path, Some(MOUNTPOINT_LABEL_VALUE)).as_deref(),
            Some("My Work Cloud")
        );
        assert_eq!(read_reg_sz(&full_path, Some(OWNER_MARKER_VALUE)), None);

        // 3. Subsequent mount refuses to clobber user's manual rename
        assert!(DriveLabelGuard::register_in_base(
            &base,
            key_name.clone(),
            "Microsoft OneDrive",
            false,
        )
        .is_none());

        // 4. Stale startup cleanup removes orphaned VeloMountOwner labels only
        let orphan_key = "##velo-abcdef#Dropbox";
        let orphan_path = format!(r"{base}\{orphan_key}");
        assert!(write_reg_sz(&orphan_path, Some(MOUNTPOINT_LABEL_VALUE), "Dropbox"));
        assert!(write_reg_sz(&orphan_path, Some(OWNER_MARKER_VALUE), "Dropbox"));
        assert_eq!(cleanup_stale_labels_in_base(&base), 1);
        assert_eq!(read_reg_sz(&orphan_path, Some(MOUNTPOINT_LABEL_VALUE)), None);
        assert_eq!(
            read_reg_sz(&full_path, Some(MOUNTPOINT_LABEL_VALUE)).as_deref(),
            Some("My Work Cloud")
        );

        // 5. preferred_explorer_label prefers custom volume_label, otherwise profile name
        let p_default = DriveProfile {
            name: String::from("새 원격 드라이브"),
            volume_label: String::from("VeloDrive"),
            ..DriveProfile::default()
        };
        assert_eq!(preferred_explorer_label(&p_default), "새 원격 드라이브");

        let p_custom = DriveProfile {
            name: String::from("새 원격 드라이브"),
            volume_label: String::from("HomeNAS"),
            ..DriveProfile::default()
        };
        assert_eq!(preferred_explorer_label(&p_custom), "HomeNAS");

        delete_key_recursive(&base);
    }
}
