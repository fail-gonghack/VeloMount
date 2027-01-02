// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Windows 11 Native Fluent Design (`WinUI 3`) rendering engine (Zero external crates).
//!
//! Combines:
//! 1. `dwmapi.dll` (`LOAD_LIBRARY_SEARCH_SYSTEM32`): OS-composited rounded window corners,
//!    seamless caption bar coloring, and live Windows 11 Neutral Light / Dark synchronization.
//! 2. `gdiplus.dll` Flat C API (`LOAD_LIBRARY_SEARCH_SYSTEM32`): 8x8 anti-aliased `8px` cards,
//!    `4px` WinUI 3 controls (`TextBox` with `1px` hairline + `2px` bottom focus bar, `ComboBox`,
//!    `Button`, sliding pill `ToggleSwitch`) on an offscreen 32-bpp top-down DIB buffer.
//! 3. System-installed `Segoe Fluent Icons` (with glyph-verified `Segoe MDL2 Assets` fallback)
//!    so buttons and protocol tiles use genuine Windows 11 vector system glyphs without bundling
//!    any proprietary font files.

#![allow(dead_code)]

use core::ffi::c_void;
use core::mem::{size_of, transmute_copy, zeroed};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

use crate::config::ProfileBackendKind;
use crate::drive_icon::{
    ICON_IDX_DROPBOX, ICON_IDX_FTP, ICON_IDX_GDRIVE, ICON_IDX_HTTP, ICON_IDX_LOCAL, ICON_IDX_MEGA,
    ICON_IDX_NFS, ICON_IDX_ONEDRIVE, ICON_IDX_S3, ICON_IDX_SFTP, ICON_IDX_SMB, ICON_IDX_WEBDAV,
};
use crate::win32_ui::{
    catch_wndproc, scale_dpi, to_wide, BeginPaint, BitBlt, ClientToScreen, CreateCompatibleDC,
    CreateDIBSection, CreateFontW, CreateSolidBrush, CreateWindowExW, DefWindowProcW, DeleteDC,
    DeleteObject, DestroyWindow, DrawTextW, EndPaint, FillRect, GetClientRect, GetGlyphIndicesW,
    GetModuleHandleW, GetMonitorInfoW, GetProcAddress, GetSystemMetrics, GetWindowLongPtrW,
    GetWindowRect, InvalidateRect, IsWindow, LoadCursorW, LoadLibraryExW, MonitorFromWindow,
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, SelectObject, SetBkMode, SetTextColor,
    SetWindowLongPtrW, SetWindowPos, ShowWindow, UpdateWindow, BITMAPINFOHEADER, DT_CALCRECT,
    DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK,
    GWLP_USERDATA, HKEY_CURRENT_USER, HTTRANSPARENT, IDC_ARROW, KEY_READ,
    LOAD_LIBRARY_SEARCH_SYSTEM32, MONITORINFO, MONITOR_DEFAULTTONEAREST, PAINTSTRUCT, POINT, RECT,
    REG_DWORD, SRCCOPY, SWP_NOACTIVATE, SWP_SHOWWINDOW, SW_HIDE, WM_ERASEBKGND, WM_NCDESTROY,
    WM_NCHITTEST, WM_PAINT, WNDCLASSEXW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TRANSPARENT,
    WS_POPUP,
};

// ─── Genuine Windows 10/11 Segoe Fluent / MDL2 System Glyph Codepoints ───────

pub const ICON_ADD: &str = "\u{E710}";
pub const ICON_CLOSE: &str = "\u{E711}";
pub const ICON_SETTINGS: &str = "\u{E713}";
pub const ICON_STOP: &str = "\u{E71A}";
pub const ICON_BACK: &str = "\u{E72B}";
pub const ICON_LOCK: &str = "\u{E72E}";
pub const ICON_CHECK: &str = "\u{E73E}";
pub const ICON_DELETE: &str = "\u{E74D}";
pub const ICON_CLOUD: &str = "\u{E753}";
pub const ICON_PLAY: &str = "\u{E768}";
pub const ICON_GLOBE: &str = "\u{E774}";
pub const ICON_SYNC: &str = "\u{E777}";
pub const ICON_HELP: &str = "\u{E897}";
pub const ICON_FOLDER_OPEN: &str = "\u{E8B7}";
pub const ICON_CHROME_CLOSE: &str = "\u{E8BB}";
pub const ICON_FEEDBACK: &str = "\u{E8BD}";
pub const ICON_COPY: &str = "\u{E8C8}";
pub const ICON_CHROME_MINIMIZE: &str = "\u{E921}";
pub const ICON_INFO: &str = "\u{E946}";
pub const ICON_SHIELD: &str = "\u{EA18}";
pub const ICON_HARD_DRIVE: &str = "\u{EDA2}";

// ─── Color & Authentic WinUI 3 Neutral Light/Dark Tokens ─────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Color {
    pub a: u8,
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Color {
    #[inline]
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { a: 255, r, g, b }
    }

    #[inline]
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { a, r, g, b }
    }

    #[inline]
    pub const fn to_argb(self) -> u32 {
        ((self.a as u32) << 24)
            | ((self.r as u32) << 16)
            | ((self.g as u32) << 8)
            | (self.b as u32)
    }

    #[inline]
    pub const fn to_colorref(self) -> u32 {
        (self.r as u32) | ((self.g as u32) << 8) | ((self.b as u32) << 16)
    }
}

/// Calibrated Windows 11 Settings (`WinUI 3`) neutral surface and control tokens.
#[derive(Clone, Copy, Debug)]
pub struct FluentPalette {
    pub is_dark: bool,
    pub bg_titlebar: Color,
    pub bg_window: Color,
    pub bg_card: Color,
    pub bg_card_subtle: Color,
    pub bg_card_hover: Color,
    pub bg_nav_selected: Color,
    pub bg_nav_hover: Color,
    pub bg_input: Color,
    pub bg_input_hover: Color,
    pub bg_input_disabled: Color,
    pub caption_hover_bg: Color,
    pub caption_press_bg: Color,

    pub border_card: Color,
    pub border_divider: Color,
    pub border_input: Color,
    pub border_input_bottom: Color,

    pub accent: Color,
    pub accent_hover: Color,
    pub accent_pressed: Color,
    pub accent_indicator: Color,

    pub btn_sec_bg: Color,
    pub btn_sec_hover: Color,
    pub btn_sec_pressed: Color,
    pub btn_sec_border: Color,

    pub success: Color,
    pub success_soft_bg: Color,
    pub success_border: Color,
    pub success_text: Color,

    pub warning: Color,
    pub warning_soft_bg: Color,
    pub warning_border: Color,
    pub warning_text: Color,

    pub danger: Color,
    pub danger_hover: Color,
    pub danger_soft_bg: Color,
    pub danger_border: Color,
    pub danger_text: Color,

    pub toggle_off_bg: Color,
    pub toggle_off_hover: Color,
    pub toggle_off_border: Color,
    pub toggle_off_knob: Color,
    pub toggle_on_knob: Color,

    pub scrollbar_thumb: Color,
    pub scrollbar_thumb_hover: Color,
    pub tooltip_bg: Color,
    pub tooltip_border: Color,
    pub tooltip_shadow: Color,

    pub text_primary: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub text_on_accent: Color,
}

impl FluentPalette {
    pub const fn light() -> Self {
        Self {
            is_dark: false,
            bg_titlebar: Color::rgb(235, 235, 235),
            bg_window: Color::rgb(243, 243, 243),
            bg_card: Color::rgb(255, 255, 255),
            bg_card_subtle: Color::rgb(249, 249, 249),
            bg_card_hover: Color::rgb(246, 246, 246),
            bg_nav_selected: Color::rgb(232, 241, 252),
            bg_nav_hover: Color::rgb(234, 234, 234),
            bg_input: Color::rgb(255, 255, 255),
            bg_input_hover: Color::rgb(251, 251, 251),
            bg_input_disabled: Color::rgb(243, 243, 243),
            caption_hover_bg: Color::rgba(0, 0, 0, 12),
            caption_press_bg: Color::rgba(0, 0, 0, 22),

            border_card: Color::rgba(0, 0, 0, 16),
            border_divider: Color::rgba(0, 0, 0, 14),
            border_input: Color::rgb(214, 214, 214),
            border_input_bottom: Color::rgb(138, 138, 138),

            accent: Color::rgb(0, 103, 192),
            accent_hover: Color::rgb(0, 91, 170),
            accent_pressed: Color::rgb(0, 78, 146),
            accent_indicator: Color::rgb(0, 103, 192),

            btn_sec_bg: Color::rgb(251, 251, 251),
            btn_sec_hover: Color::rgb(242, 242, 242),
            btn_sec_pressed: Color::rgb(232, 232, 232),
            btn_sec_border: Color::rgb(213, 213, 213),

            success: Color::rgb(15, 123, 15),
            success_soft_bg: Color::rgb(223, 246, 221),
            success_border: Color::rgb(174, 226, 170),
            success_text: Color::rgb(15, 110, 15),

            warning: Color::rgb(157, 93, 0),
            warning_soft_bg: Color::rgb(255, 244, 206),
            warning_border: Color::rgb(242, 212, 132),
            warning_text: Color::rgb(138, 81, 0),

            danger: Color::rgb(196, 43, 28),
            danger_hover: Color::rgb(172, 34, 20),
            danger_soft_bg: Color::rgb(253, 231, 233),
            danger_border: Color::rgb(244, 185, 189),
            danger_text: Color::rgb(168, 28, 18),

            toggle_off_bg: Color::rgba(0, 0, 0, 6),
            toggle_off_hover: Color::rgba(0, 0, 0, 14),
            toggle_off_border: Color::rgb(134, 134, 134),
            toggle_off_knob: Color::rgb(92, 92, 92),
            toggle_on_knob: Color::rgb(255, 255, 255),

            scrollbar_thumb: Color::rgba(0, 0, 0, 74),
            scrollbar_thumb_hover: Color::rgba(0, 0, 0, 140),
            tooltip_bg: Color::rgb(255, 255, 255),
            tooltip_border: Color::rgb(204, 204, 204),
            tooltip_shadow: Color::rgba(0, 0, 0, 26),

            text_primary: Color::rgb(26, 26, 26),
            text_secondary: Color::rgb(95, 95, 95),
            text_muted: Color::rgb(136, 136, 136),
            text_on_accent: Color::rgb(255, 255, 255),
        }
    }

    pub const fn dark() -> Self {
        Self {
            is_dark: true,
            // Authentic Windows 11 / VS Code Neutral Charcoal surfaces (#191919 / #202020 / #2B2B2B)
            bg_titlebar: Color::rgb(25, 25, 25),
            bg_window: Color::rgb(32, 32, 32),
            bg_card: Color::rgb(43, 43, 43),
            bg_card_subtle: Color::rgb(37, 37, 37),
            bg_card_hover: Color::rgb(50, 50, 50),
            bg_nav_selected: Color::rgb(45, 58, 76),
            bg_nav_hover: Color::rgb(54, 54, 54),
            bg_input: Color::rgb(29, 29, 29),
            bg_input_hover: Color::rgb(34, 34, 34),
            bg_input_disabled: Color::rgb(36, 36, 36),
            caption_hover_bg: Color::rgba(255, 255, 255, 18),
            caption_press_bg: Color::rgba(255, 255, 255, 28),

            border_card: Color::rgba(255, 255, 255, 18),
            border_divider: Color::rgba(255, 255, 255, 15),
            border_input: Color::rgb(62, 62, 62),
            border_input_bottom: Color::rgb(122, 122, 122),

            accent: Color::rgb(0, 120, 212),
            accent_hover: Color::rgb(22, 134, 222),
            accent_pressed: Color::rgb(0, 104, 186),
            accent_indicator: Color::rgb(96, 205, 255),

            btn_sec_bg: Color::rgb(53, 53, 53),
            btn_sec_hover: Color::rgb(62, 62, 62),
            btn_sec_pressed: Color::rgb(45, 45, 45),
            btn_sec_border: Color::rgb(69, 69, 69),

            success: Color::rgb(108, 203, 95),
            success_soft_bg: Color::rgb(27, 52, 29),
            success_border: Color::rgb(48, 94, 52),
            success_text: Color::rgb(134, 224, 122),

            warning: Color::rgb(252, 225, 0),
            warning_soft_bg: Color::rgb(61, 49, 20),
            warning_border: Color::rgb(108, 86, 32),
            warning_text: Color::rgb(253, 224, 122),

            danger: Color::rgb(218, 59, 48),
            danger_hover: Color::rgb(232, 76, 65),
            danger_soft_bg: Color::rgb(64, 28, 28),
            danger_border: Color::rgb(118, 48, 48),
            danger_text: Color::rgb(255, 153, 164),

            toggle_off_bg: Color::rgba(255, 255, 255, 6),
            toggle_off_hover: Color::rgba(255, 255, 255, 14),
            toggle_off_border: Color::rgb(154, 154, 154),
            toggle_off_knob: Color::rgb(206, 206, 206),
            toggle_on_knob: Color::rgb(255, 255, 255),

            scrollbar_thumb: Color::rgba(255, 255, 255, 76),
            scrollbar_thumb_hover: Color::rgba(255, 255, 255, 152),
            tooltip_bg: Color::rgb(22, 22, 22),
            tooltip_border: Color::rgb(82, 82, 82),
            tooltip_shadow: Color::rgba(0, 0, 0, 102),

            text_primary: Color::rgb(255, 255, 255),
            text_secondary: Color::rgb(184, 184, 184),
            text_muted: Color::rgb(134, 134, 134),
            text_on_accent: Color::rgb(255, 255, 255),
        }
    }

    pub fn from_system() -> Self {
        if is_system_dark_mode() {
            Self::dark()
        } else {
            Self::light()
        }
    }
}

/// Returns `(short_tag, icon_glyph, tile_bg, tile_fg)` for a backend protocol.
pub fn backend_visual_spec(
    kind: ProfileBackendKind,
    dark: bool,
) -> (&'static str, &'static str, Color, Color) {
    match (kind, dark) {
        (ProfileBackendKind::Sftp, false) => (
            "SFTP",
            ICON_SHIELD,
            Color::rgb(218, 246, 236),
            Color::rgb(12, 134, 96),
        ),
        (ProfileBackendKind::Sftp, true) => (
            "SFTP",
            ICON_SHIELD,
            Color::rgb(30, 42, 50),
            Color::rgb(52, 232, 168),
        ),
        (ProfileBackendKind::Ftp, false) => (
            "FTP/FTPS",
            ICON_SYNC,
            Color::rgb(204, 251, 241),
            Color::rgb(13, 148, 136),
        ),
        (ProfileBackendKind::Ftp, true) => (
            "FTP/FTPS",
            ICON_SYNC,
            Color::rgb(21, 62, 60),
            Color::rgb(94, 234, 212),
        ),
        (ProfileBackendKind::WebDav, false) => (
            "WebDAV",
            ICON_GLOBE,
            Color::rgb(237, 233, 254),
            Color::rgb(109, 40, 217),
        ),
        (ProfileBackendKind::WebDav, true) => (
            "WebDAV",
            ICON_GLOBE,
            Color::rgb(54, 42, 86),
            Color::rgb(210, 180, 255),
        ),
        (ProfileBackendKind::Smb, false) => (
            "SMB",
            ICON_HARD_DRIVE,
            Color::rgb(224, 231, 255),
            Color::rgb(67, 56, 202),
        ),
        (ProfileBackendKind::Smb, true) => (
            "SMB",
            ICON_HARD_DRIVE,
            Color::rgb(38, 42, 86),
            Color::rgb(165, 180, 252),
        ),
        (ProfileBackendKind::Nfs, false) => (
            "NFSv3",
            ICON_HARD_DRIVE,
            Color::rgb(220, 252, 231),
            Color::rgb(21, 128, 61),
        ),
        (ProfileBackendKind::Nfs, true) => (
            "NFSv3",
            ICON_HARD_DRIVE,
            Color::rgb(24, 60, 38),
            Color::rgb(134, 239, 172),
        ),
        (ProfileBackendKind::HttpDir, false) => (
            crate::i18n::t("backend.short.http_dir"),
            ICON_GLOBE,
            Color::rgb(224, 242, 254),
            Color::rgb(3, 105, 161),
        ),
        (ProfileBackendKind::HttpDir, true) => (
            crate::i18n::t("backend.short.http_dir"),
            ICON_GLOBE,
            Color::rgb(24, 52, 74),
            Color::rgb(125, 211, 252),
        ),
        (ProfileBackendKind::S3, false) => (
            "S3",
            ICON_HARD_DRIVE,
            Color::rgb(255, 237, 213),
            Color::rgb(194, 65, 12),
        ),
        (ProfileBackendKind::S3, true) => (
            "S3",
            ICON_HARD_DRIVE,
            Color::rgb(74, 46, 24),
            Color::rgb(253, 186, 116),
        ),
        (ProfileBackendKind::OneDrive, false) => (
            "OneDrive",
            ICON_CLOUD,
            Color::rgb(216, 244, 255),
            Color::rgb(0, 146, 224),
        ),
        (ProfileBackendKind::OneDrive, true) => (
            "OneDrive",
            ICON_CLOUD,
            Color::rgb(20, 56, 78),
            Color::rgb(64, 206, 255),
        ),
        (ProfileBackendKind::Dropbox, false) => (
            "Dropbox",
            ICON_CLOUD,
            Color::rgb(219, 232, 255),
            Color::rgb(0, 74, 230),
        ),
        (ProfileBackendKind::Dropbox, true) => (
            "Dropbox",
            ICON_CLOUD,
            Color::rgb(24, 40, 92),
            Color::rgb(104, 158, 255),
        ),
        (ProfileBackendKind::GoogleDrive, false) => (
            "Google Drive",
            ICON_CLOUD,
            Color::rgb(232, 245, 238),
            Color::rgb(22, 136, 72),
        ),
        (ProfileBackendKind::GoogleDrive, true) => (
            "Google Drive",
            ICON_CLOUD,
            Color::rgb(34, 42, 50),
            Color::rgb(240, 244, 250),
        ),
        (ProfileBackendKind::LocalFolder, false) => (
            crate::i18n::t("backend.short.local_folder"),
            ICON_FOLDER_OPEN,
            Color::rgb(232, 234, 238),
            Color::rgb(64, 72, 84),
        ),
        (ProfileBackendKind::LocalFolder, true) => (
            crate::i18n::t("backend.short.local_folder"),
            ICON_FOLDER_OPEN,
            Color::rgb(54, 56, 60),
            Color::rgb(212, 216, 222),
        ),
    }
}

/// Backward-compatible badge helper returning `(tag, bg, fg)`.
pub fn backend_badge_style(kind: ProfileBackendKind, dark: bool) -> (&'static str, Color, Color) {
    let (tag, _, bg, fg) = backend_visual_spec(kind, dark);
    (tag, bg, fg)
}

/// Detects whether Windows 10/11 App Dark Mode is enabled.
pub fn is_system_dark_mode() -> bool {
    let subkey = to_wide("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize");
    let val_name = to_wide("AppsUseLightTheme");
    let mut hkey: isize = 0;
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != 0 || hkey == 0 {
        return false;
    }
    let mut reg_type: u32 = 0;
    let mut data: u32 = 1;
    let mut cb: u32 = size_of::<u32>() as u32;
    let q = unsafe {
        RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            core::ptr::null_mut(),
            &mut reg_type,
            &mut data as *mut u32 as *mut u8,
            &mut cb,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    q == 0 && reg_type == REG_DWORD && data == 0
}

// ─── Dynamic System32 Loaders (`dwmapi.dll` & `gdiplus.dll`) ─────────────────

type DwmSetWindowAttributeFn =
    unsafe extern "system" fn(hwnd: isize, dw_attribute: u32, pv_attr: *const c_void, cb: u32) -> i32;
type DwmExtendFrameIntoClientAreaFn =
    unsafe extern "system" fn(hwnd: isize, p_mar_inset: *const DwmMargins) -> i32;

#[repr(C)]
struct DwmMargins {
    cx_left_width: i32,
    cx_right_width: i32,
    cy_top_height: i32,
    cy_bottom_height: i32,
}

const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
const DWMWA_BORDER_COLOR: u32 = 34;
const DWMWA_CAPTION_COLOR: u32 = 35;
const DWMWA_TEXT_COLOR: u32 = 36;
const DWMWCP_ROUND: i32 = 2;
const DWMWCP_ROUNDSMALL: i32 = 3;

#[derive(Clone, Copy)]
struct DwmApiFns {
    set_attr: DwmSetWindowAttributeFn,
    extend_frame: Option<DwmExtendFrameIntoClientAreaFn>,
}

static DWM_FNS: OnceLock<Option<DwmApiFns>> = OnceLock::new();

fn dwm_api_fns() -> Option<DwmApiFns> {
    *DWM_FNS.get_or_init(|| {
        let dll = to_wide("dwmapi.dll");
        let h = unsafe { LoadLibraryExW(dll.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if h == 0 {
            return None;
        }
        let p_set = unsafe { GetProcAddress(h, c"DwmSetWindowAttribute".as_ptr().cast()) };
        if p_set.is_null() {
            return None;
        }
        let p_ext = unsafe { GetProcAddress(h, c"DwmExtendFrameIntoClientArea".as_ptr().cast()) };
        Some(DwmApiFns {
            set_attr: unsafe { transmute_copy(&p_set) },
            extend_frame: if p_ext.is_null() {
                None
            } else {
                Some(unsafe { transmute_copy(&p_ext) })
            },
        })
    })
}

fn apply_win11_theme_inner(hwnd: isize, palette: &FluentPalette, caption_bg: Color) {
    if hwnd == 0 {
        return;
    }
    let Some(dwm) = dwm_api_fns() else {
        return;
    };
    let dark_val: i32 = i32::from(palette.is_dark);
    let corner_val: i32 = DWMWCP_ROUND;
    let caption_col: u32 = caption_bg.to_colorref();
    let text_col: u32 = palette.text_primary.to_colorref();
    unsafe {
        let _ = (dwm.set_attr)(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark_val as *const i32 as *const c_void,
            4,
        );
        let _ = (dwm.set_attr)(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &corner_val as *const i32 as *const c_void,
            4,
        );
        let _ = (dwm.set_attr)(
            hwnd,
            DWMWA_CAPTION_COLOR,
            &caption_col as *const u32 as *const c_void,
            4,
        );
        let _ = (dwm.set_attr)(
            hwnd,
            DWMWA_TEXT_COLOR,
            &text_col as *const u32 as *const c_void,
            4,
        );
    }
}

/// Applies Windows 11 rounded corners, immersive dark/light mode, and unified titlebar caption tone
/// (`bg_titlebar`) so sub-windows (`About`, `SSD Cache`, `Activity Log`, `Remote Folder`) match the
/// main window's custom header seamlessly.
pub fn apply_win11_window_theme(hwnd: isize, palette: &FluentPalette) {
    apply_win11_theme_inner(hwnd, palette, palette.bg_titlebar);
}

/// Applies Windows 11 `8px` rounded corners, DWM drop shadow, and `1px` border to a custom popup menu.
pub fn apply_win11_popup_menu_theme(hwnd: isize, palette: &FluentPalette) {
    if hwnd == 0 {
        return;
    }
    let Some(dwm) = dwm_api_fns() else {
        return;
    };
    let dark_val: i32 = i32::from(palette.is_dark);
    let corner_val: i32 = DWMWCP_ROUND;
    let border_col: u32 = palette.tooltip_border.to_colorref();
    unsafe {
        let _ = (dwm.set_attr)(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark_val as *const i32 as *const c_void,
            4,
        );
        let _ = (dwm.set_attr)(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &corner_val as *const i32 as *const c_void,
            4,
        );
        let _ = (dwm.set_attr)(
            hwnd,
            DWMWA_BORDER_COLOR,
            &border_col as *const u32 as *const c_void,
            4,
        );
    }
}

/// Applies Windows 11 4px small rounded corners, DWM drop shadow, and 1px border color to a popup tooltip.
pub fn apply_win11_tooltip_theme(hwnd: isize, palette: &FluentPalette) {
    if hwnd == 0 {
        return;
    }
    let Some(dwm) = dwm_api_fns() else {
        return;
    };
    let dark_val: i32 = i32::from(palette.is_dark);
    let corner_val: i32 = DWMWCP_ROUNDSMALL;
    let border_col: u32 = palette.tooltip_border.to_colorref();
    unsafe {
        let _ = (dwm.set_attr)(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark_val as *const i32 as *const c_void,
            4,
        );
        let _ = (dwm.set_attr)(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &corner_val as *const i32 as *const c_void,
            4,
        );
        let _ = (dwm.set_attr)(
            hwnd,
            DWMWA_BORDER_COLOR,
            &border_col as *const u32 as *const c_void,
            4,
        );
    }
}

/// Configures DWM for a VS Code / Windows 11 unified custom title bar (`ExtendsContentIntoTitleBar`),
/// keeping native DWM drop shadow, rounded corners, and dark/light outer border synchronization.
pub fn enable_win11_custom_titlebar(hwnd: isize, palette: &FluentPalette) {
    apply_win11_theme_inner(hwnd, palette, palette.bg_titlebar);
    if let Some(ext) = dwm_api_fns().and_then(|d| d.extend_frame) {
        let margins = DwmMargins {
            cx_left_width: 0,
            cx_right_width: 0,
            cy_top_height: 1,
            cy_bottom_height: 0,
        };
        unsafe {
            let _ = ext(hwnd, &margins);
        }
    }
}

#[repr(C)]
struct GdiplusStartupInput {
    gdiplus_version: u32,
    debug_event_callback: *const c_void,
    suppress_background_thread: i32,
    suppress_external_codecs: i32,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<GdiplusStartupInput>() == 24);
};

struct GdiPlusApi {
    _token: usize,
    create_from_hdc: unsafe extern "system" fn(isize, *mut *mut c_void) -> i32,
    delete_graphics: unsafe extern "system" fn(*mut c_void) -> i32,
    set_smoothing_mode: unsafe extern "system" fn(*mut c_void, i32) -> i32,
    create_path: unsafe extern "system" fn(i32, *mut *mut c_void) -> i32,
    reset_path: unsafe extern "system" fn(*mut c_void) -> i32,
    delete_path: unsafe extern "system" fn(*mut c_void) -> i32,
    start_path_figure: unsafe extern "system" fn(*mut c_void) -> i32,
    close_path_figure: unsafe extern "system" fn(*mut c_void) -> i32,
    add_path_arc: unsafe extern "system" fn(*mut c_void, f32, f32, f32, f32, f32, f32) -> i32,
    add_path_line: unsafe extern "system" fn(*mut c_void, f32, f32, f32, f32) -> i32,
    create_solid_fill: unsafe extern "system" fn(u32, *mut *mut c_void) -> i32,
    set_solid_fill_color: unsafe extern "system" fn(*mut c_void, u32) -> i32,
    delete_brush: unsafe extern "system" fn(*mut c_void) -> i32,
    create_pen1: unsafe extern "system" fn(u32, f32, i32, *mut *mut c_void) -> i32,
    set_pen_color: unsafe extern "system" fn(*mut c_void, u32) -> i32,
    set_pen_width: unsafe extern "system" fn(*mut c_void, f32) -> i32,
    delete_pen: unsafe extern "system" fn(*mut c_void) -> i32,
    fill_path: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> i32,
    draw_path: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> i32,
    fill_ellipse: unsafe extern "system" fn(*mut c_void, *mut c_void, f32, f32, f32, f32) -> i32,
    draw_arc:
        unsafe extern "system" fn(*mut c_void, *mut c_void, f32, f32, f32, f32, f32, f32) -> i32,
    draw_line: unsafe extern "system" fn(*mut c_void, *mut c_void, f32, f32, f32, f32) -> i32,
    set_clip_rect_i:
        unsafe extern "system" fn(*mut c_void, i32, i32, i32, i32, i32) -> i32,
    reset_clip: unsafe extern "system" fn(*mut c_void) -> i32,
}

unsafe impl Send for GdiPlusApi {}
unsafe impl Sync for GdiPlusApi {}

static GDIPLUS_API: OnceLock<Option<GdiPlusApi>> = OnceLock::new();

fn gdiplus() -> Option<&'static GdiPlusApi> {
    GDIPLUS_API
        .get_or_init(|| unsafe {
            let dll = to_wide("gdiplus.dll");
            let h = LoadLibraryExW(dll.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32);
            if h == 0 {
                return None;
            }
            unsafe fn sym<F: Copy>(h: isize, name: &'static [u8]) -> Option<F> {
                let p = unsafe { GetProcAddress(h, name.as_ptr()) };
                if p.is_null() {
                    None
                } else {
                    Some(unsafe { transmute_copy(&p) })
                }
            }
            let startup: unsafe extern "system" fn(
                *mut usize,
                *const GdiplusStartupInput,
                *mut c_void,
            ) -> i32 = sym(h, b"GdiplusStartup\0")?;
            let input = GdiplusStartupInput {
                gdiplus_version: 1,
                debug_event_callback: core::ptr::null(),
                suppress_background_thread: 0,
                suppress_external_codecs: 1,
            };
            let mut token: usize = 0;
            if startup(&mut token, &input, core::ptr::null_mut()) != 0 {
                return None;
            }
            Some(GdiPlusApi {
                _token: token,
                create_from_hdc: sym(h, b"GdipCreateFromHDC\0")?,
                delete_graphics: sym(h, b"GdipDeleteGraphics\0")?,
                set_smoothing_mode: sym(h, b"GdipSetSmoothingMode\0")?,
                create_path: sym(h, b"GdipCreatePath\0")?,
                reset_path: sym(h, b"GdipResetPath\0")?,
                delete_path: sym(h, b"GdipDeletePath\0")?,
                start_path_figure: sym(h, b"GdipStartPathFigure\0")?,
                close_path_figure: sym(h, b"GdipClosePathFigure\0")?,
                add_path_arc: sym(h, b"GdipAddPathArc\0")?,
                add_path_line: sym(h, b"GdipAddPathLine\0")?,
                create_solid_fill: sym(h, b"GdipCreateSolidFill\0")?,
                set_solid_fill_color: sym(h, b"GdipSetSolidFillColor\0")?,
                delete_brush: sym(h, b"GdipDeleteBrush\0")?,
                create_pen1: sym(h, b"GdipCreatePen1\0")?,
                set_pen_color: sym(h, b"GdipSetPenColor\0")?,
                set_pen_width: sym(h, b"GdipSetPenWidth\0")?,
                delete_pen: sym(h, b"GdipDeletePen\0")?,
                fill_path: sym(h, b"GdipFillPath\0")?,
                draw_path: sym(h, b"GdipDrawPath\0")?,
                fill_ellipse: sym(h, b"GdipFillEllipse\0")?,
                draw_arc: sym(h, b"GdipDrawArc\0")?,
                draw_line: sym(h, b"GdipDrawLine\0")?,
                set_clip_rect_i: sym(h, b"GdipSetClipRectI\0")?,
                reset_clip: sym(h, b"GdipResetClip\0")?,
            })
        })
        .as_ref()
}

// ─── Typography & Verified `Segoe Fluent Icons` Set ──────────────────────────

pub struct FluentFonts {
    /// Active UI locale code (`"en"`, `"ko"`, `"zh-CN"`, ...) for which these font handles were built.
    pub locale: &'static str,
    pub hero: isize,
    pub section: isize,
    pub body: isize,
    pub body_bold: isize,
    pub caption: isize,
    pub caption_bold: isize,
    /// `0` if neither `Segoe Fluent Icons` nor `Segoe MDL2 Assets` is installed.
    pub icon_sm: isize,
    pub icon_md: isize,
    pub icon_lg: isize,
}

impl FluentFonts {
    pub fn new(dpi: u32) -> Self {
        Self::new_for_locale(dpi, crate::i18n::current_locale_code())
    }

    pub fn new_for_locale(dpi: u32, locale: &'static str) -> Self {
        let icon_family = detect_system_icon_font_family();
        let (icon_sm, icon_md, icon_lg) = match icon_family {
            Some(face) => (
                make_named_font(face, 10, 400, dpi),
                make_named_font(face, 11, 400, dpi),
                make_named_font(face, 15, 400, dpi),
            ),
            None => (0, 0, 0),
        };
        let ui_face = resolve_ui_font_family(locale);
        Self {
            locale,
            hero: make_named_font(ui_face, 13, 600, dpi),
            section: make_named_font(ui_face, 10, 600, dpi),
            body: make_named_font(ui_face, 9, 400, dpi),
            body_bold: make_named_font(ui_face, 9, 600, dpi),
            caption: make_named_font(ui_face, 8, 400, dpi),
            caption_bold: make_named_font(ui_face, 8, 600, dpi),
            icon_sm,
            icon_md,
            icon_lg,
        }
    }

    /// Rebuilds the font handles in-place if the active UI locale has changed since creation.
    /// Returns `true` when rebuilt so callers can re-apply `WM_SETFONT` to child Win32 `EDIT` controls.
    pub fn refresh_if_locale_changed(&mut self, dpi: u32) -> bool {
        let cur = crate::i18n::current_locale_code();
        if self.locale != cur {
            *self = Self::new_for_locale(dpi, cur);
            true
        } else {
            false
        }
    }
}

impl Drop for FluentFonts {
    fn drop(&mut self) {
        unsafe {
            for h in [
                self.hero,
                self.section,
                self.body,
                self.body_bold,
                self.caption,
                self.caption_bold,
                self.icon_sm,
                self.icon_md,
                self.icon_lg,
            ] {
                if h != 0 {
                    DeleteObject(h);
                }
            }
        }
    }
}

static ICON_FONT_FAMILY: OnceLock<Option<&'static str>> = OnceLock::new();
static UI_FONT_JA: OnceLock<&'static str> = OnceLock::new();
static UI_FONT_ZH_CN: OnceLock<&'static str> = OnceLock::new();
static UI_FONT_ZH_TW: OnceLock<&'static str> = OnceLock::new();
static UI_FONT_KO: OnceLock<&'static str> = OnceLock::new();
static UI_FONT_DEFAULT: OnceLock<&'static str> = OnceLock::new();

/// Probes candidate Windows font families with `GetGlyphIndicesW(..., GGI_MARK_NONEXISTING_GLYPHS)`
/// and returns the first installed typeface containing all `probe_glyphs`.
fn probe_font_family_with_glyphs(
    candidates: &[&'static str],
    probe_glyphs: &[u16; 4],
    fallback: &'static str,
) -> &'static str {
    unsafe {
        let dc = CreateCompatibleDC(0);
        if dc == 0 {
            return fallback;
        }
        let mut found = fallback;
        for &candidate in candidates {
            let f = make_named_font(candidate, 9, 400, 96);
            if f != 0 {
                let prev = SelectObject(dc, f);
                let mut gi: [u16; 4] = [0xFFFF; 4];
                let n = GetGlyphIndicesW(dc, probe_glyphs.as_ptr(), 4, gi.as_mut_ptr(), 1);
                SelectObject(dc, prev);
                DeleteObject(f);
                if n == 4 && gi.iter().all(|&g| g != 0xFFFF && g != 0) {
                    found = candidate;
                    break;
                }
            }
        }
        DeleteDC(dc);
        found
    }
}

/// Returns the best native Windows 10/11 ClearType UI font family for `locale`.
/// - `ja` → `Yu Gothic UI` (fallback `Meiryo UI` → `Meiryo` → `MS UI Gothic` → `Segoe UI`)
/// - `zh-CN` → `Microsoft YaHei UI` (fallback `Microsoft YaHei` → `SimSun` → `Segoe UI`)
/// - `zh-TW` → `Microsoft JhengHei UI` (fallback `Microsoft JhengHei` → `PMingLiU` → `Segoe UI`)
/// - `ko` → `Malgun Gothic` (fallback `Segoe UI`)
/// - `en` / others → `Segoe UI` (fallback `Malgun Gothic` → `Microsoft YaHei UI`)
pub fn resolve_ui_font_family(locale: &str) -> &'static str {
    match locale {
        "ja" => UI_FONT_JA.get_or_init(|| {
            // Probe Japanese Hiragana, Katakana, and common Kanji (`あ`, `ア`, `設`, `接`).
            probe_font_family_with_glyphs(
                &["Yu Gothic UI", "Meiryo UI", "Meiryo", "MS UI Gothic", "Segoe UI"],
                &[0x3042, 0x30A2, 0x8A2D, 0x63A5],
                "Yu Gothic UI",
            )
        }),
        "zh-CN" => UI_FONT_ZH_CN.get_or_init(|| {
            // Probe Simplified-only characters (`简`, `体`, `设`, `驱`) so non-SC fonts never falsely match.
            probe_font_family_with_glyphs(
                &["Microsoft YaHei UI", "Microsoft YaHei", "SimSun", "Segoe UI"],
                &[0x7B80, 0x4F53, 0x8BBE, 0x9A71],
                "Microsoft YaHei UI",
            )
        }),
        "zh-TW" => UI_FONT_ZH_TW.get_or_init(|| {
            // Probe Traditional-only characters (`繁`, `體`, `設`, `驅`) so non-TC fonts never falsely match.
            probe_font_family_with_glyphs(
                &["Microsoft JhengHei UI", "Microsoft JhengHei", "PMingLiU", "Segoe UI"],
                &[0x7E41, 0x9AD4, 0x8A2D, 0x9A45],
                "Microsoft JhengHei UI",
            )
        }),
        "ko" => UI_FONT_KO.get_or_init(|| {
            // Probe Hangul syllables (`가`, `나`, `한`, `글`).
            probe_font_family_with_glyphs(
                &["Malgun Gothic", "Segoe UI"],
                &[0xAC00, 0xB098, 0xD55C, 0xAE00],
                "Malgun Gothic",
            )
        }),
        _ => UI_FONT_DEFAULT.get_or_init(|| {
            probe_font_family_with_glyphs(
                &["Segoe UI", "Malgun Gothic", "Microsoft YaHei UI"],
                &['A' as u16, 'g' as u16, 'W' as u16, '0' as u16],
                "Segoe UI",
            )
        }),
    }
}

/// Returns the native UI font family matching the currently active UI locale.
pub fn active_ui_font_family() -> &'static str {
    resolve_ui_font_family(crate::i18n::current_locale_code())
}

/// Probes `Segoe Fluent Icons` (Windows 11) and `Segoe MDL2 Assets` (Windows 10/11)
/// using `GetGlyphIndicesW(..., GGI_MARK_NONEXISTING_GLYPHS)` so we never render missing `□` boxes.
fn detect_system_icon_font_family() -> Option<&'static str> {
    *ICON_FONT_FAMILY.get_or_init(|| unsafe {
        let dc = CreateCompatibleDC(0);
        if dc == 0 {
            return None;
        }
        let mut found = None;
        // Verify Settings gear (E713), Feedback/Message (E8BD), ChromeMinimize (E921), and ChromeClose (E8BB) all exist
        let probe_glyphs: [u16; 4] = [0xE713, 0xE8BD, 0xE921, 0xE8BB];
        for candidate in ["Segoe Fluent Icons", "Segoe MDL2 Assets"] {
            let f = make_named_font(candidate, 11, 400, 96);
            if f != 0 {
                let prev = SelectObject(dc, f);
                let mut gi: [u16; 4] = [0xFFFF; 4];
                let n = GetGlyphIndicesW(dc, probe_glyphs.as_ptr(), 4, gi.as_mut_ptr(), 1);
                SelectObject(dc, prev);
                DeleteObject(f);
                if n == 4 && gi.iter().all(|&g| g != 0xFFFF && g != 0) {
                    found = Some(candidate);
                    break;
                }
            }
        }
        DeleteDC(dc);
        found
    })
}

fn make_named_font(face_name: &str, point_size: i32, weight: i32, dpi: u32) -> isize {
    let height = -((point_size as i64 * dpi as i64 + 36) / 72) as i32;
    let face = to_wide(face_name);
    unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            1, // DEFAULT_CHARSET
            0,
            0,
            5, // CLEARTYPE_QUALITY
            0,
            face.as_ptr(),
        )
    }
}

pub struct FluentBrushes {
    pub input_bg: isize,
    pub input_disabled_bg: isize,
    pub card_bg: isize,
    pub card_subtle_bg: isize,
}

impl FluentBrushes {
    pub fn new(p: &FluentPalette) -> Self {
        unsafe {
            Self {
                input_bg: CreateSolidBrush(p.bg_input.to_colorref()),
                input_disabled_bg: CreateSolidBrush(p.bg_input_disabled.to_colorref()),
                card_bg: CreateSolidBrush(p.bg_card.to_colorref()),
                card_subtle_bg: CreateSolidBrush(p.bg_card_subtle.to_colorref()),
            }
        }
    }
}

impl Drop for FluentBrushes {
    fn drop(&mut self) {
        unsafe {
            for b in [
                self.input_bg,
                self.input_disabled_bg,
                self.card_bg,
                self.card_subtle_bg,
            ] {
                if b != 0 {
                    DeleteObject(b);
                }
            }
        }
    }
}

// ─── Geometry Helpers ────────────────────────────────────────────────────────

#[inline]
pub const fn rect(x: i32, y: i32, w: i32, h: i32) -> RECT {
    RECT {
        left: x,
        top: y,
        right: x + w,
        bottom: y + h,
    }
}

#[inline]
pub fn rect_dpi(lx: i32, ly: i32, lw: i32, lh: i32, dpi: u32) -> RECT {
    rect(
        scale_dpi(lx, dpi),
        scale_dpi(ly, dpi),
        scale_dpi(lw, dpi),
        scale_dpi(lh, dpi),
    )
}

#[inline]
pub const fn pt_in_rect(rc: RECT, px: i32, py: i32) -> bool {
    px >= rc.left && px < rc.right && py >= rc.top && py < rc.bottom
}

/// Computes the thumb rectangle inside `track_rc` when `content_h > view_h`.
/// Returns `None` when all content fits within `view_h` (no scrollbar needed).
pub fn compute_scrollbar_thumb_rect(
    track_rc: RECT,
    content_h: i32,
    view_h: i32,
    scroll_pos: i32,
    min_thumb_h: i32,
) -> Option<RECT> {
    let track_h = track_rc.bottom - track_rc.top;
    if content_h <= view_h || view_h <= 0 || track_h <= 0 {
        return None;
    }
    let raw_thumb_h = ((track_h as i64 * view_h as i64) / (content_h as i64)) as i32;
    let thumb_h = raw_thumb_h.clamp(min_thumb_h.min(track_h).max(1), track_h);
    let max_scroll = (content_h - view_h).max(1);
    let avail_travel = (track_h - thumb_h).max(0);
    let clamped_scroll = scroll_pos.clamp(0, max_scroll);
    let thumb_top =
        track_rc.top + ((avail_travel as i64 * clamped_scroll as i64) / (max_scroll as i64)) as i32;
    Some(RECT {
        left: track_rc.left,
        top: thumb_top,
        right: track_rc.right,
        bottom: thumb_top + thumb_h,
    })
}

// ─── Offscreen Double-Buffered GDI+ Vector Canvas ────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonStyle {
    Accent,
    Secondary,
    Danger,
    DangerOutline,
    Ghost,
}

/// Encodes `text` into UTF-16 without heap allocation for strings up to 128 UTF-8 bytes
/// (valid UTF-8 always produces `<= text.len()` UTF-16 code units).
#[inline]
fn with_utf16_slice<R>(text: &str, f: impl FnOnce(&[u16]) -> R) -> R {
    if text.len() <= 128 {
        let mut stack_buf = [0u16; 128];
        let mut len = 0usize;
        for u in text.encode_utf16() {
            stack_buf[len] = u;
            len += 1;
        }
        f(&stack_buf[..len])
    } else {
        let heap_buf: Vec<u16> = text.encode_utf16().collect();
        f(&heap_buf)
    }
}

struct ScratchDc(isize);

impl Drop for ScratchDc {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                DeleteDC(self.0);
            }
        }
    }
}

thread_local! {
    static SCRATCH_DC: ScratchDc = ScratchDc(unsafe { CreateCompatibleDC(0) });
}

pub struct FluentCanvas {
    pub hdc: isize,
    pub width: i32,
    pub height: i32,
    #[cfg(test)]
    bits: *mut u8,
    hbm: isize,
    old_bm: isize,
    gp: *mut c_void,
    gp_brush: *mut c_void,
    gp_pen: *mut c_void,
    gp_path: *mut c_void,
}

impl FluentCanvas {
    pub fn new(ref_hdc: isize, width: i32, height: i32) -> Option<Self> {
        let w = width.max(1);
        let h = height.max(1);
        let mem_dc = unsafe { CreateCompatibleDC(ref_hdc) };
        if mem_dc == 0 {
            return None;
        }
        let bmi = BITMAPINFOHEADER {
            bi_size: size_of::<BITMAPINFOHEADER>() as u32,
            bi_width: w,
            bi_height: -h,
            bi_planes: 1,
            bi_bit_count: 32,
            bi_compression: 0,
            bi_size_image: (w as u32) * (h as u32) * 4,
            bi_x_pels_per_meter: 0,
            bi_y_pels_per_meter: 0,
            bi_clr_used: 0,
            bi_clr_important: 0,
        };
        let mut bits: *mut u8 = core::ptr::null_mut();
        let hbm = unsafe { CreateDIBSection(mem_dc, &bmi, 0, &mut bits, 0, 0) };
        if hbm == 0 {
            unsafe {
                DeleteDC(mem_dc);
            }
            return None;
        }
        let old_bm = unsafe { SelectObject(mem_dc, hbm) };
        unsafe {
            SetBkMode(mem_dc, 1);
        }

        let mut gp: *mut c_void = core::ptr::null_mut();
        let mut gp_brush: *mut c_void = core::ptr::null_mut();
        let mut gp_pen: *mut c_void = core::ptr::null_mut();
        let mut gp_path: *mut c_void = core::ptr::null_mut();
        if let Some(api) = gdiplus() {
            unsafe {
                if (api.create_from_hdc)(mem_dc, &mut gp) == 0 && !gp.is_null() {
                    let _ = (api.set_smoothing_mode)(gp, 4); // SmoothingModeAntiAlias
                    let _ = (api.create_solid_fill)(0, &mut gp_brush);
                    let _ = (api.create_pen1)(0, 1.0, 2, &mut gp_pen);
                    let _ = (api.create_path)(0, &mut gp_path);
                }
            }
        }

        Some(Self {
            hdc: mem_dc,
            width: w,
            height: h,
            #[cfg(test)]
            bits,
            hbm,
            old_bm,
            gp,
            gp_brush,
            gp_pen,
            gp_path,
        })
    }

    #[inline]
    unsafe fn configure_brush(&self, api: &GdiPlusApi, color: Color) -> *mut c_void {
        if self.gp_brush.is_null() {
            return core::ptr::null_mut();
        }
        unsafe {
            let _ = (api.set_solid_fill_color)(self.gp_brush, color.to_argb());
        }
        self.gp_brush
    }

    #[inline]
    unsafe fn configure_pen(&self, api: &GdiPlusApi, color: Color, width: f32) -> *mut c_void {
        if self.gp_pen.is_null() {
            return core::ptr::null_mut();
        }
        unsafe {
            let _ = (api.set_pen_color)(self.gp_pen, color.to_argb());
            let _ = (api.set_pen_width)(self.gp_pen, width);
        }
        self.gp_pen
    }

    pub fn present_to(&self, target_hdc: isize) {
        unsafe {
            let _ = BitBlt(
                target_hdc,
                0,
                0,
                self.width,
                self.height,
                self.hdc,
                0,
                0,
                SRCCOPY,
            );
        }
    }

    /// Synchronizes both Win32 GDI (`IntersectClipRect`) and GDI+ (`GdipSetClipRectI`) clip regions
    /// so scrolled cards never bleed past the viewport into headers or bottom bars.
    pub fn set_clip_rect(&self, rc: RECT) -> i32 {
        let saved = unsafe { crate::win32_ui::SaveDC(self.hdc) };
        unsafe {
            crate::win32_ui::IntersectClipRect(self.hdc, rc.left, rc.top, rc.right, rc.bottom);
        }
        if let (Some(api), false) = (gdiplus(), self.gp.is_null()) {
            unsafe {
                let _ = (api.set_clip_rect_i)(
                    self.gp,
                    rc.left,
                    rc.top,
                    (rc.right - rc.left).max(0),
                    (rc.bottom - rc.top).max(0),
                    0, // CombineModeReplace
                );
            }
        }
        saved
    }

    pub fn reset_clip(&self, saved_dc: i32) {
        if let (Some(api), false) = (gdiplus(), self.gp.is_null()) {
            unsafe {
                let _ = (api.reset_clip)(self.gp);
            }
        }
        if saved_dc != 0 {
            unsafe {
                crate::win32_ui::RestoreDC(self.hdc, saved_dc);
            }
        }
    }

    pub fn fill_rect(&self, rc: RECT, color: Color) {
        if rc.right <= rc.left || rc.bottom <= rc.top {
            return;
        }
        unsafe {
            let br = CreateSolidBrush(color.to_colorref());
            if br != 0 {
                FillRect(self.hdc, &rc, br);
                DeleteObject(br);
            }
        }
    }

    pub fn draw_hline(&self, x1: i32, x2: i32, y: i32, color: Color) {
        if x2 <= x1 {
            return;
        }
        if let (Some(api), false) = (gdiplus(), self.gp.is_null()) {
            unsafe {
                let pen = self.configure_pen(api, color, 1.0);
                if !pen.is_null() {
                    let _ = (api.draw_line)(self.gp, pen, x1 as f32, y as f32, x2 as f32, y as f32);
                    return;
                }
            }
        }
        self.fill_rect(rect(x1, y, x2 - x1, 1), color);
    }

    pub fn draw_vline(&self, x: i32, y1: i32, y2: i32, color: Color) {
        if y2 <= y1 {
            return;
        }
        if let (Some(api), false) = (gdiplus(), self.gp.is_null()) {
            unsafe {
                let pen = self.configure_pen(api, color, 1.0);
                if !pen.is_null() {
                    let _ = (api.draw_line)(self.gp, pen, x as f32, y1 as f32, x as f32, y2 as f32);
                    return;
                }
            }
        }
        self.fill_rect(rect(x, y1, 1, y2 - y1), color);
    }

    fn build_rounded_path(
        &self,
        api: &GdiPlusApi,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
    ) -> *mut c_void {
        if self.gp_path.is_null() {
            return core::ptr::null_mut();
        }
        let path = self.gp_path;
        unsafe {
            if (api.reset_path)(path) != 0 {
                return core::ptr::null_mut();
            }
            let r = radius.clamp(0.0, (w.min(h) * 0.5).max(0.0));
            let d = r * 2.0;
            let _ = (api.start_path_figure)(path);
            if d <= 0.5 {
                let _ = (api.add_path_line)(path, x, y, x + w, y);
                let _ = (api.add_path_line)(path, x + w, y, x + w, y + h);
                let _ = (api.add_path_line)(path, x + w, y + h, x, y + h);
            } else {
                let _ = (api.add_path_arc)(path, x, y, d, d, 180.0, 90.0);
                let _ = (api.add_path_arc)(path, x + w - d, y, d, d, 270.0, 90.0);
                let _ = (api.add_path_arc)(path, x + w - d, y + h - d, d, d, 0.0, 90.0);
                let _ = (api.add_path_arc)(path, x, y + h - d, d, d, 90.0, 90.0);
            }
            let _ = (api.close_path_figure)(path);
        }
        path
    }

    pub fn fill_round_rect_f(&self, x: f32, y: f32, w: f32, h: f32, radius: f32, fill: Color) {
        if w <= 0.0 || h <= 0.0 || fill.a == 0 {
            return;
        }
        if let (Some(api), false) = (gdiplus(), self.gp.is_null()) {
            let path = self.build_rounded_path(api, x, y, w, h, radius);
            if !path.is_null() {
                unsafe {
                    let brush = self.configure_brush(api, fill);
                    if !brush.is_null() {
                        let _ = (api.fill_path)(self.gp, brush, path);
                    }
                }
                return;
            }
        }
        self.fill_rect(rect(x as i32, y as i32, w as i32, h as i32), fill);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn stroke_round_rect_f(
        &self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        radius: f32,
        stroke: Color,
        thickness: f32,
    ) {
        if w <= 0.0 || h <= 0.0 || stroke.a == 0 || thickness <= 0.0 {
            return;
        }
        if let (Some(api), false) = (gdiplus(), self.gp.is_null()) {
            let path = self.build_rounded_path(api, x, y, w, h, radius);
            if !path.is_null() {
                unsafe {
                    let pen = self.configure_pen(api, stroke, thickness);
                    if !pen.is_null() {
                        let _ = (api.draw_path)(self.gp, pen, path);
                    }
                }
            }
        }
    }

    /// Draws an elevated Windows 11 rounded surface (`fill` + crisp `1px` hairline border).
    pub fn draw_card(&self, rc: RECT, radius: f32, fill: Color, border: Color) {
        let x = rc.left as f32;
        let y = rc.top as f32;
        let w = (rc.right - rc.left) as f32;
        let h = (rc.bottom - rc.top) as f32;
        if w <= 1.0 || h <= 1.0 {
            return;
        }
        self.fill_round_rect_f(x, y, w, h, radius, fill);
        if border.a > 0 {
            self.stroke_round_rect_f(
                x + 0.5,
                y + 0.5,
                (w - 1.0).max(1.0),
                (h - 1.0).max(1.0),
                (radius - 0.5).max(0.0),
                border,
                1.0,
            );
        }
    }

    pub fn fill_circle(&self, cx: f32, cy: f32, radius: f32, fill: Color) {
        if radius <= 0.0 || fill.a == 0 {
            return;
        }
        if let (Some(api), false) = (gdiplus(), self.gp.is_null()) {
            unsafe {
                let brush = self.configure_brush(api, fill);
                if !brush.is_null() {
                    let _ = (api.fill_ellipse)(
                        self.gp,
                        brush,
                        cx - radius,
                        cy - radius,
                        radius * 2.0,
                        radius * 2.0,
                    );
                }
            }
        }
    }

    /// Draws an anti-aliased vector chevron (`▾` when `down == true`, `▸` when `down == false`).
    pub fn draw_chevron(&self, cx: f32, cy: f32, half: f32, down: bool, color: Color, width: f32) {
        let Some(api) = gdiplus() else {
            return;
        };
        if self.gp.is_null() {
            return;
        }
        unsafe {
            let pen = self.configure_pen(api, color, width);
            if !pen.is_null() {
                if down {
                    let _ = (api.draw_line)(
                        self.gp,
                        pen,
                        cx - half,
                        cy - half * 0.45,
                        cx,
                        cy + half * 0.55,
                    );
                    let _ = (api.draw_line)(
                        self.gp,
                        pen,
                        cx,
                        cy + half * 0.55,
                        cx + half,
                        cy - half * 0.45,
                    );
                } else {
                    let _ = (api.draw_line)(
                        self.gp,
                        pen,
                        cx - half * 0.45,
                        cy - half,
                        cx + half * 0.55,
                        cy,
                    );
                    let _ = (api.draw_line)(
                        self.gp,
                        pen,
                        cx + half * 0.55,
                        cy,
                        cx - half * 0.45,
                        cy + half,
                    );
                }
            }
        }
    }

    /// Draws VeloMount's rounded squircle badge + crisp vector `'V'` drive emblem.
    pub fn draw_brand_badge(&self, x: i32, y: i32, size: i32, active: bool) {
        let bg = if active {
            Color::rgb(16, 158, 96)
        } else {
            Color::rgb(0, 120, 212)
        };
        let s = size as f32;
        self.fill_round_rect_f(x as f32, y as f32, s, s, (s * 0.25).max(4.0), bg);

        if let (Some(api), false) = (gdiplus(), self.gp.is_null()) {
            let stroke = (s * 0.088).max(1.8);
            unsafe {
                let pen = self.configure_pen(api, Color::rgb(255, 255, 255), stroke);
                if !pen.is_null() {
                    let fx = x as f32;
                    let fy = y as f32;
                    let _ = (api.draw_line)(
                        self.gp,
                        pen,
                        fx + s * 0.28,
                        fy + s * 0.24,
                        fx + s * 0.50,
                        fy + s * 0.62,
                    );
                    let _ = (api.draw_line)(
                        self.gp,
                        pen,
                        fx + s * 0.50,
                        fy + s * 0.62,
                        fx + s * 0.72,
                        fy + s * 0.24,
                    );
                    let _ = (api.draw_line)(
                        self.gp,
                        pen,
                        fx + s * 0.26,
                        fy + s * 0.76,
                        fx + s * 0.74,
                        fy + s * 0.76,
                    );
                }
            }
        }
    }

    fn stroke_line(&self, x1: f32, y1: f32, x2: f32, y2: f32, col: Color, width: f32) {
        if col.a == 0 || width <= 0.0 || self.gp.is_null() {
            return;
        }
        let Some(api) = gdiplus() else {
            return;
        };
        unsafe {
            let pen = self.configure_pen(api, col, width);
            if !pen.is_null() {
                let _ = (api.draw_line)(self.gp, pen, x1, y1, x2, y2);
            }
        }
    }

    fn fill_diamond(&self, cx: f32, cy: f32, rx: f32, ry: f32, fill: Color) {
        if fill.a == 0 || rx <= 0.0 || ry <= 0.0 || self.gp.is_null() || self.gp_path.is_null() {
            return;
        }
        let Some(api) = gdiplus() else {
            return;
        };
        unsafe {
            let path = self.gp_path;
            if (api.reset_path)(path) != 0 {
                return;
            }
            let _ = (api.start_path_figure)(path);
            let _ = (api.add_path_line)(path, cx, cy - ry, cx + rx, cy);
            let _ = (api.add_path_line)(path, cx + rx, cy, cx, cy + ry);
            let _ = (api.add_path_line)(path, cx, cy + ry, cx - rx, cy);
            let _ = (api.close_path_figure)(path);
            let brush = self.configure_brush(api, fill);
            if !brush.is_null() {
                let _ = (api.fill_path)(self.gp, brush, path);
            }
        }
    }

    /// Draws the unified 1:1 Dashboard protocol icon tile matching VeloMount's Windows 11 Explorer
    /// drive icon badges (`icon_idx` = `1..=12`, matching `drive_icon::ICON_IDX_*` and `build.rs`).
    pub fn draw_protocol_tile(&self, rc: RECT, icon_idx: i32, is_dark: bool) {
        let w = (rc.right - rc.left) as f32;
        let h = (rc.bottom - rc.top) as f32;
        if w <= 4.0 || h <= 4.0 {
            return;
        }
        let x = rc.left as f32;
        let y = rc.top as f32;
        let s = w.min(h);
        let r = (s * 0.18).max(4.0);
        let cx = x + w * 0.5;
        let cy = y + h * 0.5;
        // Scale factor mapping our 32x32 logical glyph coordinates cleanly into `rc`
        let u = s / 32.0;

        let (bg, border, fg) = match (icon_idx, is_dark) {
            (ICON_IDX_GDRIVE, true) => (
                Color::rgb(34, 40, 48),
                Color::rgba(0, 0, 0, 0),
                Color::rgb(245, 248, 252),
            ),
            (ICON_IDX_GDRIVE, false) => (
                Color::rgb(252, 253, 255),
                Color::rgba(0, 0, 0, 0),
                Color::rgb(42, 48, 58),
            ),
            (ICON_IDX_ONEDRIVE, true) => (
                Color::rgb(20, 56, 78),
                Color::rgba(44, 196, 250, 74),
                Color::rgb(64, 206, 255),
            ),
            (ICON_IDX_ONEDRIVE, false) => (
                Color::rgb(218, 244, 255),
                Color::rgba(0, 146, 224, 64),
                Color::rgb(0, 134, 214),
            ),
            (ICON_IDX_DROPBOX, true) => (
                Color::rgb(22, 38, 88),
                Color::rgba(78, 140, 255, 80),
                Color::rgb(96, 152, 255),
            ),
            (ICON_IDX_DROPBOX, false) => (
                Color::rgb(220, 232, 255),
                Color::rgba(0, 74, 230, 64),
                Color::rgb(0, 82, 230),
            ),
            (ICON_IDX_MEGA, true) => (
                Color::rgb(64, 24, 28),
                Color::rgba(236, 40, 46, 92),
                Color::rgb(248, 84, 90),
            ),
            (ICON_IDX_MEGA, false) => (
                Color::rgb(254, 226, 226),
                Color::rgba(210, 28, 34, 72),
                Color::rgb(214, 28, 34),
            ),
            (ICON_IDX_WEBDAV, true) => (
                Color::rgb(52, 38, 84),
                Color::rgba(148, 86, 248, 82),
                Color::rgb(184, 142, 255),
            ),
            (ICON_IDX_WEBDAV, false) => (
                Color::rgb(237, 233, 254),
                Color::rgba(109, 40, 217, 62),
                Color::rgb(112, 42, 220),
            ),
            (ICON_IDX_S3, true) => (
                Color::rgb(70, 42, 22),
                Color::rgba(255, 148, 20, 82),
                Color::rgb(255, 168, 56),
            ),
            (ICON_IDX_S3, false) => (
                Color::rgb(255, 237, 213),
                Color::rgba(206, 84, 8, 64),
                Color::rgb(214, 96, 12),
            ),
            (ICON_IDX_SFTP, true) => (
                Color::rgb(28, 38, 46),
                Color::rgba(52, 232, 168, 84),
                Color::rgb(52, 232, 168),
            ),
            (ICON_IDX_SFTP, false) => (
                Color::rgb(220, 247, 238),
                Color::rgba(12, 134, 96, 66),
                Color::rgb(10, 126, 88),
            ),
            (ICON_IDX_SMB, true) => (
                Color::rgb(38, 42, 86),
                Color::rgba(106, 112, 244, 82),
                Color::rgb(154, 162, 255),
            ),
            (ICON_IDX_SMB, false) => (
                Color::rgb(226, 232, 255),
                Color::rgba(67, 56, 202, 62),
                Color::rgb(72, 62, 212),
            ),
            (ICON_IDX_NFS, true) => (
                Color::rgb(24, 58, 38),
                Color::rgba(40, 188, 94, 82),
                Color::rgb(82, 224, 134),
            ),
            (ICON_IDX_NFS, false) => (
                Color::rgb(220, 252, 231),
                Color::rgba(21, 128, 61, 62),
                Color::rgb(21, 134, 64),
            ),
            (ICON_IDX_FTP, true) => (
                Color::rgb(20, 60, 58),
                Color::rgba(24, 188, 170, 82),
                Color::rgb(74, 224, 206),
            ),
            (ICON_IDX_FTP, false) => (
                Color::rgb(206, 250, 242),
                Color::rgba(13, 148, 136, 62),
                Color::rgb(13, 138, 126),
            ),
            (ICON_IDX_HTTP, true) => (
                Color::rgb(20, 54, 70),
                Color::rgba(16, 176, 208, 82),
                Color::rgb(78, 214, 240),
            ),
            (ICON_IDX_HTTP, false) => (
                Color::rgb(220, 244, 252),
                Color::rgba(12, 114, 146, 62),
                Color::rgb(12, 128, 162),
            ),
            (ICON_IDX_LOCAL, true) => (
                Color::rgb(50, 54, 60),
                Color::rgba(156, 166, 180, 74),
                Color::rgb(198, 206, 218),
            ),
            _ => (
                Color::rgb(232, 235, 240),
                Color::rgba(92, 102, 116, 64),
                Color::rgb(72, 82, 96),
            ),
        };

        self.fill_round_rect_f(x, y, w, h, r, bg);
        if icon_idx == ICON_IDX_GDRIVE {
            // Iconic Google 4-color quadrant border drawn as 4 direct open paths (never mutates clip!)
            let bw = (u * 1.65).max(1.45);
            let x0 = x + bw * 0.5;
            let y0 = y + bw * 0.5;
            let w0 = (w - bw).max(2.0);
            let h0 = (h - bw).max(2.0);
            let r0 = (r - bw * 0.4).clamp(1.0, (w0.min(h0) * 0.45).max(1.0));
            let d = r0 * 2.0;
            let mx = x0 + w0 * 0.5;
            let my = y0 + h0 * 0.5;
            let x1 = x0 + w0;
            let y1 = y0 + h0;

            if let (Some(api), false) = (gdiplus(), self.gp.is_null()) {
                struct CornerArc {
                    col: Color,
                    a0: (f32, f32),
                    a1: (f32, f32),
                    arc: (f32, f32, f32),
                    b0: (f32, f32),
                    b1: (f32, f32),
                }
                let corners = [
                    // Top-Left: Google Blue
                    CornerArc { col: Color::rgb(66, 133, 244), a0: (x0, my), a1: (x0, y0 + r0), arc: (x0, y0, 180.0), b0: (x0 + r0, y0), b1: (mx, y0) },
                    // Top-Right: Google Red
                    CornerArc { col: Color::rgb(234, 67, 53), a0: (mx, y0), a1: (x1 - r0, y0), arc: (x1 - d, y0, 270.0), b0: (x1, y0 + r0), b1: (x1, my) },
                    // Bottom-Right: Google Gold
                    CornerArc { col: Color::rgb(244, 180, 0), a0: (x1, my), a1: (x1, y1 - r0), arc: (x1 - d, y1 - d, 0.0), b0: (x1 - r0, y1), b1: (mx, y1) },
                    // Bottom-Left: Google Green
                    CornerArc { col: Color::rgb(52, 168, 83), a0: (mx, y1), a1: (x0 + r0, y1), arc: (x0, y1 - d, 90.0), b0: (x0, y1 - r0), b1: (x0, my) },
                ];
                for c in &corners {
                    if self.gp_path.is_null() {
                        break;
                    }
                    unsafe {
                        let path = self.gp_path;
                        if (api.reset_path)(path) == 0 {
                            let _ = (api.start_path_figure)(path);
                            let _ = (api.add_path_line)(path, c.a0.0, c.a0.1, c.a1.0, c.a1.1);
                            let _ = (api.add_path_arc)(path, c.arc.0, c.arc.1, d, d, c.arc.2, 90.0);
                            let _ = (api.add_path_line)(path, c.b0.0, c.b0.1, c.b1.0, c.b1.1);
                            let pen = self.configure_pen(api, c.col, bw);
                            if !pen.is_null() {
                                let _ = (api.draw_path)(self.gp, pen, path);
                            }
                        }
                    }
                }
            }
        } else if border.a > 0 {
            self.stroke_round_rect_f(
                x + 0.5,
                y + 0.5,
                (w - 1.0).max(1.0),
                (h - 1.0).max(1.0),
                (r - 0.5).max(1.0),
                border,
                1.0,
            );
        }

        // Draw matching 1:1 vector symbol inside tile
        let sw = (u * 2.15).max(1.45);
        match icon_idx {
            ICON_IDX_GDRIVE => {
                // Crisp 'V' inside Google 4-color rim
                self.stroke_line(cx - 5.2 * u, cy - 4.0 * u, cx, cy + 4.8 * u, fg, sw * 1.15);
                self.stroke_line(cx, cy + 4.8 * u, cx + 5.2 * u, cy - 4.0 * u, fg, sw * 1.15);
            }
            ICON_IDX_ONEDRIVE => {
                // Soft puffy OneDrive cloud
                self.fill_round_rect_f(
                    cx - 6.8 * u,
                    cy - 0.1 * u,
                    13.8 * u,
                    5.4 * u,
                    2.7 * u,
                    fg,
                );
                self.fill_circle(cx - 3.3 * u, cy + 0.3 * u, 3.6 * u, fg);
                self.fill_circle(cx + 1.2 * u, cy - 1.6 * u, 4.6 * u, fg);
                self.fill_circle(cx + 4.6 * u, cy + 1.1 * u, 3.0 * u, fg);
            }
            ICON_IDX_DROPBOX => {
                // Crisp angular Open Box / Diamond (unmistakably different from OneDrive's round cloud!)
                self.fill_diamond(cx, cy - 2.6 * u, 6.6 * u, 3.6 * u, fg);
                self.fill_diamond(cx, cy + 3.4 * u, 4.2 * u, 2.5 * u, fg);
                self.stroke_line(cx - 5.8 * u, cy + 1.0 * u, cx - 0.8 * u, cy + 4.2 * u, fg, sw);
                self.stroke_line(cx + 5.8 * u, cy + 1.0 * u, cx + 0.8 * u, cy + 4.2 * u, fg, sw);
            }
            ICON_IDX_MEGA => {
                // Bold geometric 'M'
                self.stroke_line(cx - 5.5 * u, cy + 5.2 * u, cx - 5.5 * u, cy - 5.0 * u, fg, sw * 1.1);
                self.stroke_line(cx + 5.5 * u, cy + 5.2 * u, cx + 5.5 * u, cy - 5.0 * u, fg, sw * 1.1);
                self.stroke_line(cx - 5.2 * u, cy - 4.6 * u, cx, cy + 1.6 * u, fg, sw * 1.05);
                self.stroke_line(cx, cy + 1.6 * u, cx + 5.2 * u, cy - 4.6 * u, fg, sw * 1.05);
            }
            ICON_IDX_SFTP => {
                // Iconic SSH terminal prompt `>_`
                self.stroke_line(cx - 5.8 * u, cy - 4.2 * u, cx - 0.8 * u, cy, fg, sw * 1.12);
                self.stroke_line(cx - 5.8 * u, cy + 4.2 * u, cx - 0.8 * u, cy, fg, sw * 1.12);
                self.stroke_line(cx + 1.0 * u, cy + 4.2 * u, cx + 6.4 * u, cy + 4.2 * u, fg, sw * 1.08);
            }
            ICON_IDX_WEBDAV => {
                // Clean WebDAV Globe
                let rad = 6.4 * u;
                if let (Some(api), false) = (gdiplus(), self.gp.is_null()) {
                    unsafe {
                        let pen = self.configure_pen(api, fg, sw * 0.85);
                        if !pen.is_null() {
                            let _ = (api.draw_arc)(
                                self.gp,
                                pen,
                                cx - rad,
                                cy - rad,
                                rad * 2.0,
                                rad * 2.0,
                                0.0,
                                360.0,
                            );
                            let _ = (api.draw_line)(self.gp, pen, cx - rad, cy, cx + rad, cy);
                            let _ = (api.draw_line)(self.gp, pen, cx, cy - rad, cx, cy + rad);
                        }
                    }
                }
            }
            ICON_IDX_S3 => {
                // Stacked S3 cylinder / bucket bars
                for dy in [-4.4f32, 0.0, 4.4] {
                    self.fill_round_rect_f(
                        cx - 5.8 * u,
                        cy + (dy - 1.55) * u,
                        11.6 * u,
                        3.1 * u,
                        1.55 * u,
                        fg,
                    );
                }
            }
            ICON_IDX_SMB => {
                // SMB shared network 3-node icon
                self.stroke_line(cx - 4.4 * u, cy, cx + 4.0 * u, cy - 4.2 * u, fg, sw * 0.85);
                self.stroke_line(cx - 4.4 * u, cy, cx + 4.0 * u, cy + 4.2 * u, fg, sw * 0.85);
                self.fill_circle(cx - 4.4 * u, cy, 2.3 * u, fg);
                self.fill_circle(cx + 4.0 * u, cy - 4.2 * u, 2.3 * u, fg);
                self.fill_circle(cx + 4.0 * u, cy + 4.2 * u, 2.3 * u, fg);
            }
            ICON_IDX_NFS => {
                // NFS 2-tier server stack
                for dy in [-3.1f32, 3.1] {
                    self.fill_round_rect_f(
                        cx - 6.2 * u,
                        cy + (dy - 2.1) * u,
                        12.4 * u,
                        4.2 * u,
                        1.2 * u,
                        fg,
                    );
                }
            }
            ICON_IDX_FTP => {
                // Bidirectional transfer arrows `⇄`
                self.stroke_line(cx - 5.6 * u, cy - 2.8 * u, cx + 5.2 * u, cy - 2.8 * u, fg, sw * 0.9);
                self.stroke_line(cx + 2.4 * u, cy - 5.4 * u, cx + 5.4 * u, cy - 2.8 * u, fg, sw * 0.85);
                self.stroke_line(cx - 5.2 * u, cy + 2.8 * u, cx + 5.6 * u, cy + 2.8 * u, fg, sw * 0.9);
                self.stroke_line(cx - 2.4 * u, cy + 5.4 * u, cx - 5.4 * u, cy + 2.8 * u, fg, sw * 0.85);
            }
            ICON_IDX_HTTP => {
                // Interlocking web link pills
                self.stroke_round_rect_f(
                    cx - 6.6 * u,
                    cy - 2.6 * u,
                    8.2 * u,
                    5.2 * u,
                    2.6 * u,
                    fg,
                    sw * 0.85,
                );
                self.stroke_round_rect_f(
                    cx - 1.6 * u,
                    cy - 2.6 * u,
                    8.2 * u,
                    5.2 * u,
                    2.6 * u,
                    fg,
                    sw * 0.85,
                );
            }
            _ => {
                // Clean folder silhouette (LocalFolder)
                self.fill_round_rect_f(
                    cx - 6.0 * u,
                    cy - 5.2 * u,
                    5.6 * u,
                    3.0 * u,
                    1.0 * u,
                    fg,
                );
                self.fill_round_rect_f(
                    cx - 6.0 * u,
                    cy - 3.0 * u,
                    12.0 * u,
                    8.0 * u,
                    1.5 * u,
                    fg,
                );
            }
        }
    }

    /// Draws authentic WinUI 3 `4px`-rounded `TextBox` chrome around an inset borderless `EDIT`:
    /// - Exact same interior `bg_input` fill as `WM_CTLCOLOREDIT` (zero halo/donut seam!)
    /// - Crisp `1px` outer hairline border
    /// - Direct `2px` bottom `#60CDFF`/`#0067C0` accent line when focused, or `1px` subtle bottom baseline when idle.
    pub fn draw_textbox_chrome(
        &self,
        rc: RECT,
        focused: bool,
        hovered: bool,
        enabled: bool,
        p: &FluentPalette,
        dpi: u32,
    ) {
        let r = scale_dpi(4, dpi) as f32;
        // Keep interior fill identical to `WM_CTLCOLOREDIT` (`bg_input` / `bg_input_disabled`)
        // so the child EDIT rectangle never creates a visible two-tone seam!
        let fill = if enabled {
            p.bg_input
        } else {
            p.bg_input_disabled
        };
        let border = if !enabled {
            p.border_divider
        } else if focused {
            p.accent_indicator
        } else if hovered {
            p.border_input_bottom
        } else {
            p.border_input
        };
        self.draw_card(rc, r, fill, border);

        if enabled {
            let inset = scale_dpi(2, dpi).max(2) as f32;
            let bar_w = ((rc.right - rc.left) as f32 - inset * 2.0).max(2.0);
            if focused {
                let bar_h = scale_dpi(2, dpi).max(2) as f32;
                self.fill_round_rect_f(
                    rc.left as f32 + inset,
                    rc.bottom as f32 - bar_h,
                    bar_w,
                    bar_h,
                    bar_h * 0.5,
                    p.accent_indicator,
                );
            } else {
                self.draw_hline(
                    rc.left + scale_dpi(3, dpi),
                    rc.right - scale_dpi(3, dpi),
                    rc.bottom - 1,
                    p.border_input_bottom,
                );
            }
        }
    }

    /// Draws a WinUI 3 `4px`-rounded `ComboBox` selector with right-aligned vector chevron.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_dropdown_box(
        &self,
        rc: RECT,
        label: &str,
        hovered: bool,
        enabled: bool,
        font: isize,
        p: &FluentPalette,
        dpi: u32,
    ) {
        let r = scale_dpi(4, dpi) as f32;
        let fill = if !enabled {
            p.bg_input_disabled
        } else if hovered {
            p.btn_sec_hover
        } else {
            p.btn_sec_bg
        };
        let border = if !enabled {
            p.border_divider
        } else {
            p.btn_sec_border
        };
        self.draw_card(rc, r, fill, border);

        let pad_l = scale_dpi(10, dpi);
        let chev_zone = scale_dpi(26, dpi);
        let txt_rc = RECT {
            left: rc.left + pad_l,
            top: rc.top,
            right: (rc.right - chev_zone).max(rc.left + pad_l),
            bottom: rc.bottom,
        };
        let fg = if enabled { p.text_primary } else { p.text_muted };
        self.draw_text(
            txt_rc,
            label,
            font,
            fg,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        let cx = (rc.right - scale_dpi(13, dpi)) as f32;
        let cy = ((rc.top + rc.bottom) as f32) * 0.5;
        let half = scale_dpi(4, dpi).max(3) as f32;
        self.draw_chevron(
            cx,
            cy,
            half,
            true,
            if enabled { p.text_secondary } else { p.text_muted },
            scale_dpi(1, dpi).max(1) as f32 * 1.35,
        );
    }

    fn resolve_button_colors(
        style: ButtonStyle,
        hovered: bool,
        pressed: bool,
        enabled: bool,
        p: &FluentPalette,
    ) -> (Color, Color, Color) {
        if !enabled {
            return (p.bg_input_disabled, p.border_divider, p.text_muted);
        }
        match style {
            ButtonStyle::Accent => {
                let bg = if pressed {
                    p.accent_pressed
                } else if hovered {
                    p.accent_hover
                } else {
                    p.accent
                };
                (bg, Color::rgba(255, 255, 255, 22), p.text_on_accent)
            }
            ButtonStyle::Secondary => {
                let bg = if pressed {
                    p.btn_sec_pressed
                } else if hovered {
                    p.btn_sec_hover
                } else {
                    p.btn_sec_bg
                };
                (bg, p.btn_sec_border, p.text_primary)
            }
            ButtonStyle::Danger => {
                let bg = if hovered || pressed {
                    p.danger_hover
                } else {
                    p.danger
                };
                (bg, Color::rgba(0, 0, 0, 0), Color::rgb(255, 255, 255))
            }
            ButtonStyle::DangerOutline => {
                let bg = if hovered || pressed {
                    p.danger_soft_bg
                } else {
                    p.btn_sec_bg
                };
                let bd = if hovered || pressed {
                    p.danger_border
                } else {
                    p.btn_sec_border
                };
                let fg = if hovered || pressed {
                    p.danger_text
                } else {
                    p.text_secondary
                };
                (bg, bd, fg)
            }
            ButtonStyle::Ghost => {
                let bg = if pressed {
                    p.btn_sec_pressed
                } else if hovered {
                    p.bg_nav_hover
                } else {
                    Color::rgba(0, 0, 0, 0)
                };
                let fg = if hovered || pressed {
                    p.text_primary
                } else {
                    p.text_secondary
                };
                (bg, Color::rgba(0, 0, 0, 0), fg)
            }
        }
    }

    /// Draws a WinUI 3 `4px`-rounded button (`label` centered).
    #[allow(clippy::too_many_arguments)]
    pub fn draw_button(
        &self,
        rc: RECT,
        label: &str,
        style: ButtonStyle,
        hovered: bool,
        pressed: bool,
        enabled: bool,
        font: isize,
        p: &FluentPalette,
        dpi: u32,
    ) {
        let r = scale_dpi(4, dpi) as f32;
        let (fill, border, fg) = Self::resolve_button_colors(style, hovered, pressed, enabled, p);
        if fill.a > 0 || border.a > 0 {
            self.draw_card(rc, r, fill, border);
        }
        self.draw_text(
            rc,
            label,
            font,
            fg,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }

    /// Draws a WinUI 3 `4px`-rounded button with a centered `Segoe Fluent Icons` glyph + label
    /// (gracefully centering `label` alone if no system icon font is present).
    #[allow(clippy::too_many_arguments)]
    pub fn draw_icon_text_button(
        &self,
        rc: RECT,
        icon_glyph: &str,
        label: &str,
        style: ButtonStyle,
        hovered: bool,
        pressed: bool,
        enabled: bool,
        fonts: &FluentFonts,
        bold: bool,
        p: &FluentPalette,
        dpi: u32,
    ) {
        let text_font = if bold { fonts.body_bold } else { fonts.body };
        if fonts.icon_sm == 0 || icon_glyph.is_empty() {
            self.draw_button(rc, label, style, hovered, pressed, enabled, text_font, p, dpi);
            return;
        }
        let r = scale_dpi(4, dpi) as f32;
        let (fill, border, fg) = Self::resolve_button_colors(style, hovered, pressed, enabled, p);
        if fill.a > 0 || border.a > 0 {
            self.draw_card(rc, r, fill, border);
        }
        let pad_x = scale_dpi(6, dpi);
        let icon_w = scale_dpi(16, dpi);
        let gap = scale_dpi(5, dpi);
        let text_w = self.measure_text_width(label, text_font);
        let btn_w = rc.right - rc.left;
        let content_w = icon_w + gap + text_w;
        let start_x = (rc.left + (btn_w - content_w) / 2).max(rc.left + pad_x);

        let icon_rc = rect(start_x, rc.top, icon_w, rc.bottom - rc.top);
        self.draw_text(
            icon_rc,
            icon_glyph,
            fonts.icon_sm,
            fg,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
        );
        let txt_left = start_x + icon_w + gap;
        let txt_right = (rc.right - pad_x).max(txt_left);
        let txt_rc = RECT {
            left: txt_left,
            top: rc.top,
            right: txt_right,
            bottom: rc.bottom,
        };
        self.draw_text(
            txt_rc,
            label,
            text_font,
            fg,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
    }

    /// Draws a square/compact icon-only button using `Segoe Fluent Icons` (with `fallback_txt` if unavailable).
    #[allow(clippy::too_many_arguments)]
    pub fn draw_icon_only_button(
        &self,
        rc: RECT,
        icon_glyph: &str,
        fallback_txt: &str,
        style: ButtonStyle,
        hovered: bool,
        pressed: bool,
        enabled: bool,
        fonts: &FluentFonts,
        p: &FluentPalette,
        dpi: u32,
    ) {
        if fonts.icon_md != 0 {
            self.draw_button(
                rc,
                icon_glyph,
                style,
                hovered,
                pressed,
                enabled,
                fonts.icon_md,
                p,
                dpi,
            );
        } else {
            self.draw_button(
                rc,
                fallback_txt,
                style,
                hovered,
                pressed,
                enabled,
                fonts.caption_bold,
                p,
                dpi,
            );
        }
    }

    /// Draws an authentic full-bleed Windows 11 / VS Code window caption button (`—` Minimize or `✕` Close).
    /// Close (`is_close == true`) lights up in Windows 11 `#C42B1C` Crimson Red with a white glyph on hover.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_caption_button(
        &self,
        rc: RECT,
        is_close: bool,
        hovered: bool,
        pressed: bool,
        window_active: bool,
        fonts: &FluentFonts,
        p: &FluentPalette,
    ) {
        let w = (rc.right - rc.left) as f32;
        let h = (rc.bottom - rc.top) as f32;
        if w <= 0.0 || h <= 0.0 {
            return;
        }

        let (bg, fg) = if is_close && pressed {
            (Color::rgb(178, 38, 24), Color::rgb(255, 255, 255))
        } else if is_close && hovered {
            (Color::rgb(196, 43, 28), Color::rgb(255, 255, 255))
        } else if pressed {
            (p.caption_press_bg, p.text_primary)
        } else if hovered {
            (p.caption_hover_bg, p.text_primary)
        } else {
            let idle_fg = if window_active {
                p.text_primary
            } else {
                p.text_muted
            };
            (Color::rgba(0, 0, 0, 0), idle_fg)
        };

        if bg.a > 0 {
            self.fill_round_rect_f(rc.left as f32, rc.top as f32, w, h, 0.0, bg);
        }

        let (glyph, font) = if fonts.icon_sm != 0 {
            (
                if is_close {
                    ICON_CHROME_CLOSE
                } else {
                    ICON_CHROME_MINIMIZE
                },
                fonts.icon_sm,
            )
        } else {
            (if is_close { "✕" } else { "—" }, fonts.body)
        };
        self.draw_text(rc, glyph, font, fg, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    /// Draws an authentic WinUI 3 pill `ToggleSwitch` (`40x20` logical px).
    pub fn draw_toggle_switch(
        &self,
        rc: RECT,
        checked: bool,
        hovered: bool,
        enabled: bool,
        p: &FluentPalette,
        dpi: u32,
    ) {
        let w = (rc.right - rc.left) as f32;
        let h = (rc.bottom - rc.top) as f32;
        let r = h * 0.5;
        let x = rc.left as f32;
        let y = rc.top as f32;

        if checked {
            let fill = if !enabled {
                p.text_muted
            } else if hovered {
                p.accent_hover
            } else {
                p.accent
            };
            self.fill_round_rect_f(x, y, w, h, r, fill);
            let knob_r = (h * 0.30)
                + if hovered && enabled {
                    scale_dpi(1, dpi) as f32 * 0.5
                } else {
                    0.0
                };
            self.fill_circle(x + w - r, y + r, knob_r, p.toggle_on_knob);
        } else {
            let fill = if hovered && enabled {
                p.toggle_off_hover
            } else {
                p.toggle_off_bg
            };
            self.fill_round_rect_f(x, y, w, h, r, fill);
            self.stroke_round_rect_f(
                x + 0.6,
                y + 0.6,
                (w - 1.2).max(1.0),
                (h - 1.2).max(1.0),
                (r - 0.6).max(1.0),
                p.toggle_off_border,
                scale_dpi(1, dpi).max(1) as f32 * 1.15,
            );
            let knob_r = (h * 0.26)
                + if hovered && enabled {
                    scale_dpi(1, dpi) as f32 * 0.5
                } else {
                    0.0
                };
            self.fill_circle(x + r, y + r, knob_r, p.toggle_off_knob);
        }
    }

    /// Draws a 3-state "traffic-light" WinUI 3 pill switch (`50x20` logical px):
    /// - `state == 0` (`Off`): neutral outline track + left grey knob
    /// - `state == 1` (`ErrorsOnly`): warm Fluent amber track + centered white knob
    /// - `state == 2` (`All`): Fluent cobalt accent track + right white knob
    ///
    /// Subtle tick dots sit on the two unselected slots so the 3-step affordance is immediate.
    pub fn draw_tri_toggle_switch(
        &self,
        rc: RECT,
        state: u8,
        hovered: bool,
        enabled: bool,
        p: &FluentPalette,
        dpi: u32,
    ) {
        let w = (rc.right - rc.left) as f32;
        let h = (rc.bottom - rc.top) as f32;
        let r = h * 0.5;
        let x = rc.left as f32;
        let y = rc.top as f32;

        let slot = state.min(2) as usize;
        let centers = [x + r, x + w * 0.5, x + w - r];
        let cy = y + r;

        let (track_fill, track_border, knob_col, dot_col) = match slot {
            0 => {
                let fill = if hovered && enabled {
                    p.toggle_off_hover
                } else {
                    p.toggle_off_bg
                };
                let dot = if p.is_dark {
                    Color::rgba(255, 255, 255, 80)
                } else {
                    Color::rgba(0, 0, 0, 74)
                };
                (fill, Some(p.toggle_off_border), p.toggle_off_knob, dot)
            }
            1 => {
                let fill = if !enabled {
                    p.text_muted
                } else if p.is_dark {
                    if hovered {
                        Color::rgb(232, 166, 36)
                    } else {
                        Color::rgb(216, 150, 20)
                    }
                } else if hovered {
                    Color::rgb(188, 114, 0)
                } else {
                    Color::rgb(208, 130, 0)
                };
                (fill, None, p.toggle_on_knob, Color::rgba(255, 255, 255, 118))
            }
            _ => {
                let fill = if !enabled {
                    p.text_muted
                } else if hovered {
                    p.accent_hover
                } else {
                    p.accent
                };
                (fill, None, p.toggle_on_knob, Color::rgba(255, 255, 255, 118))
            }
        };

        self.fill_round_rect_f(x, y, w, h, r, track_fill);
        if let Some(bd) = track_border {
            self.stroke_round_rect_f(
                x + 0.6,
                y + 0.6,
                (w - 1.2).max(1.0),
                (h - 1.2).max(1.0),
                (r - 0.6).max(1.0),
                bd,
                scale_dpi(1, dpi).max(1) as f32 * 1.15,
            );
        }

        let dot_r = (h * 0.085).max(1.35);
        for (idx, &cx) in centers.iter().enumerate() {
            if idx != slot {
                self.fill_circle(cx, cy, dot_r, dot_col);
            }
        }

        let hover_bump = if hovered && enabled {
            scale_dpi(1, dpi) as f32 * 0.45
        } else {
            0.0
        };
        let knob_r = (if slot == 0 { h * 0.27 } else { h * 0.30 }) + hover_bump;
        if slot != 0 {
            self.fill_circle(
                centers[slot],
                cy + (h * 0.03).max(0.75),
                knob_r,
                Color::rgba(0, 0, 0, 42),
            );
        }
        self.fill_circle(centers[slot], cy, knob_r, knob_col);
    }

    /// Draws an anti-aliased Windows 11 `ProgressRing` spinner arc (`phase_deg` rotates 0..360).
    #[allow(clippy::too_many_arguments)]
    pub fn draw_spinner_arc(
        &self,
        cx: f32,
        cy: f32,
        radius: f32,
        phase_deg: f32,
        track_color: Color,
        arc_color: Color,
        stroke: f32,
    ) {
        if radius <= 1.0 || stroke <= 0.0 || self.gp.is_null() {
            return;
        }
        let Some(api) = gdiplus() else {
            return;
        };
        let x = cx - radius;
        let y = cy - radius;
        let d = radius * 2.0;
        unsafe {
            if track_color.a > 0 {
                let track_pen = self.configure_pen(api, track_color, stroke);
                if !track_pen.is_null() {
                    let _ = (api.draw_arc)(self.gp, track_pen, x, y, d, d, 0.0, 360.0);
                }
            }
            let pen = self.configure_pen(api, arc_color, stroke);
            if !pen.is_null() {
                let _ = (api.draw_arc)(self.gp, pen, x, y, d, d, phase_deg % 360.0, 250.0);
            }
        }
    }

    /// Draws a crisp vector eye icon inside `rc` for `PasswordBox` reveal/hide buttons
    /// (`revealed == false` draws a subtle diagonal slash across the eye).
    pub fn draw_password_eye_button(
        &self,
        rc: RECT,
        revealed: bool,
        hovered: bool,
        pressed: bool,
        p: &FluentPalette,
        dpi: u32,
    ) {
        let w = (rc.right - rc.left) as f32;
        let h = (rc.bottom - rc.top) as f32;
        if w <= 4.0 || h <= 4.0 {
            return;
        }
        let r = scale_dpi(3, dpi) as f32;
        if pressed {
            self.fill_round_rect_f(rc.left as f32, rc.top as f32, w, h, r, p.btn_sec_pressed);
        } else if hovered || revealed {
            let bg = if revealed {
                p.bg_nav_selected
            } else {
                p.bg_nav_hover
            };
            self.fill_round_rect_f(rc.left as f32, rc.top as f32, w, h, r, bg);
        }

        let fg = if revealed {
            p.accent_indicator
        } else if hovered {
            p.text_primary
        } else {
            p.text_secondary
        };

        let cx = (rc.left + rc.right) as f32 * 0.5;
        let cy = (rc.top + rc.bottom) as f32 * 0.5;
        let rx = scale_dpi(7, dpi).max(6) as f32;
        let ry = scale_dpi(5, dpi).max(4) as f32;
        let stroke = (scale_dpi(1, dpi).max(1) as f32) * 1.35;

        if let (Some(api), false) = (gdiplus(), self.gp.is_null()) {
            unsafe {
                let pen = self.configure_pen(api, fg, stroke);
                if !pen.is_null() {
                    // Upper & lower almond eyelid arcs
                    let _ = (api.draw_arc)(
                        self.gp,
                        pen,
                        cx - rx,
                        cy - ry * 0.85,
                        rx * 2.0,
                        ry * 2.2,
                        205.0,
                        130.0,
                    );
                    let _ = (api.draw_arc)(
                        self.gp,
                        pen,
                        cx - rx,
                        cy - ry * 1.35,
                        rx * 2.0,
                        ry * 2.2,
                        25.0,
                        130.0,
                    );
                    if !revealed {
                        let sl = scale_dpi(6, dpi).max(5) as f32;
                        let _ = (api.draw_line)(
                            self.gp,
                            pen,
                            cx - sl,
                            cy + sl * 0.78,
                            cx + sl,
                            cy - sl * 0.78,
                        );
                    }
                }
            }
        }
        self.fill_circle(cx, cy, (scale_dpi(2, dpi).max(2) as f32) * 0.95, fg);
    }

    pub fn draw_pill_badge(&self, rc: RECT, text: &str, bg: Color, fg: Color, font: isize) {
        let h = (rc.bottom - rc.top) as f32;
        self.fill_round_rect_f(
            rc.left as f32,
            rc.top as f32,
            (rc.right - rc.left) as f32,
            h,
            (h * 0.32).max(4.0),
            bg,
        );
        self.draw_text(rc, text, font, fg, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }

    /// Draws a slim Win11 overlay scrollbar pill (expands slightly when hovered or dragged).
    pub fn draw_scrollbar(
        &self,
        track_rc: RECT,
        thumb_rc: RECT,
        active_or_hovered: bool,
        p: &FluentPalette,
        dpi: u32,
    ) {
        let track_w = track_rc.right - track_rc.left;
        let track_h = track_rc.bottom - track_rc.top;
        if track_w <= 0 || track_h <= 0 {
            return;
        }
        if active_or_hovered {
            let track_fill = if p.is_dark {
                Color::rgba(255, 255, 255, 14)
            } else {
                Color::rgba(0, 0, 0, 12)
            };
            self.fill_round_rect_f(
                track_rc.left as f32,
                track_rc.top as f32,
                track_w as f32,
                track_h as f32,
                (track_w as f32) * 0.5,
                track_fill,
            );
        }
        let pill_w = if active_or_hovered {
            scale_dpi(6, dpi).max(5).min(track_w)
        } else {
            scale_dpi(4, dpi).max(3).min(track_w)
        };
        let pill_x = track_rc.left as f32 + ((track_w - pill_w) as f32) * 0.5;
        let pill_h = (thumb_rc.bottom - thumb_rc.top).max(scale_dpi(16, dpi)) as f32;
        let color = if active_or_hovered {
            p.scrollbar_thumb_hover
        } else {
            p.scrollbar_thumb
        };
        self.fill_round_rect_f(
            pill_x,
            thumb_rc.top as f32,
            pill_w as f32,
            pill_h,
            (pill_w as f32) * 0.5,
            color,
        );
    }

    /// Draws an accent horizontal insertion guide line with end dots during card drag-reordering.
    pub fn draw_drop_indicator(&self, x1: i32, x2: i32, y: i32, color: Color, dpi: u32) {
        if x2 <= x1 {
            return;
        }
        let bar_h = scale_dpi(2, dpi).max(2);
        let dot_r = scale_dpi(3, dpi).max(3) as f32;
        self.fill_round_rect_f(
            x1 as f32,
            (y - bar_h / 2) as f32,
            (x2 - x1) as f32,
            bar_h as f32,
            (bar_h as f32) * 0.5,
            color,
        );
        self.fill_circle(x1 as f32 + dot_r, y as f32, dot_r, color);
        self.fill_circle(x2 as f32 - dot_r, y as f32, dot_r, color);
    }

    pub fn measure_text_width(&self, text: &str, font: isize) -> i32 {
        if text.is_empty() {
            return 0;
        }
        with_utf16_slice(text, |wide| {
            let mut rc = RECT::default();
            unsafe {
                let prev_font = if font != 0 {
                    SelectObject(self.hdc, font)
                } else {
                    0
                };
                DrawTextW(
                    self.hdc,
                    wide.as_ptr(),
                    wide.len() as i32,
                    &mut rc,
                    DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX,
                );
                if prev_font != 0 {
                    SelectObject(self.hdc, prev_font);
                }
            }
            (rc.right - rc.left).max(0)
        })
    }

    pub fn draw_text(&self, mut rc: RECT, text: &str, font: isize, color: Color, flags: u32) {
        if text.is_empty() || rc.right <= rc.left || rc.bottom <= rc.top {
            return;
        }
        with_utf16_slice(text, |wide| unsafe {
            let prev_font = if font != 0 {
                SelectObject(self.hdc, font)
            } else {
                0
            };
            SetTextColor(self.hdc, color.to_colorref());
            DrawTextW(
                self.hdc,
                wide.as_ptr(),
                wide.len() as i32,
                &mut rc,
                flags | DT_NOPREFIX,
            );
            if prev_font != 0 {
                SelectObject(self.hdc, prev_font);
            }
        });
    }

    /// Exports the offscreen DIB as an anti-aliased Win11 rounded-corner 32-bpp ARGB PNG (`#[cfg(test)]` doc asset helper).
    #[cfg(test)]
    pub fn save_rounded_window_png(
        &self,
        out_path: &std::path::Path,
        corner_radius: f32,
        border_color: Color,
    ) -> Result<(), String> {
        #[repr(C)]
        struct Guid {
            data1: u32,
            data2: u16,
            data3: u16,
            data4: [u8; 8],
        }

        // Draw crisp 1px outer DWM window frame stroke before extracting pixels
        self.stroke_round_rect_f(
            0.5,
            0.5,
            (self.width as f32 - 1.0).max(1.0),
            (self.height as f32 - 1.0).max(1.0),
            corner_radius,
            border_color,
            1.15,
        );

        let _ = gdiplus().ok_or_else(|| String::from("gdiplus initialization failed"))?;
        if self.bits.is_null() {
            return Err(String::from("DIB bits pointer is null"));
        }

        let w = self.width as usize;
        let h = self.height as usize;
        let byte_len = w * h * 4;
        let src = unsafe { core::slice::from_raw_parts(self.bits, byte_len) };
        let mut argb = src.to_vec();

        // GDI DrawTextW clears alpha bytes on text pixels to 0; restore opaque alpha inside
        // the rounded window mask and 4x4 supersample the 4 rounded corners for transparent PNG edges.
        let r = corner_radius.max(0.0);
        let wf = w as f32;
        let hf = h as f32;
        for y in 0..h {
            for x in 0..w {
                let idx = (y * w + x) * 4;
                let xf = x as f32;
                let yf = y as f32;
                let in_corner_zone =
                    (xf < r || xf >= wf - r) && (yf < r || yf >= hf - r) && r > 0.5;
                if !in_corner_zone {
                    argb[idx + 3] = 255;
                } else {
                    let cx = if xf < r { r } else { wf - r };
                    let cy = if yf < r { r } else { hf - r };
                    let mut inside = 0u32;
                    for sy in 0..4 {
                        for sx in 0..4 {
                            let px = xf + (sx as f32 + 0.5) * 0.25;
                            let py = yf + (sy as f32 + 0.5) * 0.25;
                            let dx = px - cx;
                            let dy = py - cy;
                            if dx * dx + dy * dy <= r * r {
                                inside += 1;
                            }
                        }
                    }
                    let alpha = ((inside * 255 + 8) / 16) as u8;
                    if alpha == 0 {
                        argb[idx] = 0;
                        argb[idx + 1] = 0;
                        argb[idx + 2] = 0;
                        argb[idx + 3] = 0;
                    } else {
                        argb[idx + 3] = alpha;
                    }
                }
            }
        }

        let dll = to_wide("gdiplus.dll");
        let h_dll = unsafe { LoadLibraryExW(dll.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if h_dll == 0 {
            return Err(String::from("failed loading gdiplus.dll"));
        }
        unsafe {
            let p_create = GetProcAddress(h_dll, c"GdipCreateBitmapFromScan0".as_ptr().cast());
            let p_save = GetProcAddress(h_dll, c"GdipSaveImageToFile".as_ptr().cast());
            let p_dispose = GetProcAddress(h_dll, c"GdipDisposeImage".as_ptr().cast());
            if p_create.is_null() || p_save.is_null() || p_dispose.is_null() {
                return Err(String::from("missing GDI+ bitmap export symbols"));
            }
            let create_bm: unsafe extern "system" fn(
                i32,
                i32,
                i32,
                i32,
                *const u8,
                *mut *mut c_void,
            ) -> i32 = transmute_copy(&p_create);
            let save_img: unsafe extern "system" fn(
                *mut c_void,
                *const u16,
                *const Guid,
                *const c_void,
            ) -> i32 = transmute_copy(&p_save);
            let dispose_img: unsafe extern "system" fn(*mut c_void) -> i32 =
                transmute_copy(&p_dispose);

            // PixelFormat32bppARGB = 0x0026200A
            let mut gp_bm: *mut c_void = core::ptr::null_mut();
            let st1 = create_bm(
                self.width,
                self.height,
                (w * 4) as i32,
                0x0026_200A,
                argb.as_ptr(),
                &mut gp_bm,
            );
            if st1 != 0 || gp_bm.is_null() {
                return Err(format!("GdipCreateBitmapFromScan0 failed with status {st1}"));
            }

            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            // Built-in Windows GDI+ PNG encoder CLSID: {557CF406-1A04-11D3-9A73-0000F81EF32E}
            let png_clsid = Guid {
                data1: 0x557C_F406,
                data2: 0x1A04,
                data3: 0x11D3,
                data4: [0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2E],
            };
            let wide_path = to_wide(&out_path.to_string_lossy());
            let st2 = save_img(gp_bm, wide_path.as_ptr(), &png_clsid, core::ptr::null());
            let _ = dispose_img(gp_bm);
            if st2 != 0 {
                return Err(format!("GdipSaveImageToFile failed with status {st2}"));
            }
        }
        Ok(())
    }

    /// Captures a live Win32 window (such as a native `MessageBoxW` dialog) cleanly into a
    /// rounded PNG using `PrintWindow(PW_RENDERFULLCONTENT)` and DWM extended frame bounds
    /// without touching the user's desktop background.
    #[cfg(test)]
    pub fn capture_live_window_png(hwnd: isize, out_path: &std::path::Path) -> Result<(), String> {
        #[link(name = "user32")]
        extern "system" {
            fn PrintWindow(hwnd: isize, hdc_blt: isize, n_flags: u32) -> i32;
        }

        let mut win_rc = RECT::default();
        if unsafe { GetWindowRect(hwnd, &mut win_rc) } == 0 {
            return Err(String::from("GetWindowRect failed"));
        }
        let win_w = (win_rc.right - win_rc.left).max(1);
        let win_h = (win_rc.bottom - win_rc.top).max(1);

        let full = Self::new(0, win_w, win_h)
            .ok_or_else(|| String::from("failed allocating capture canvas"))?;
        // PW_RENDERFULLCONTENT = 2 captures full DWM/ComCtl32 v6 native rendering
        let ok = unsafe { PrintWindow(hwnd, full.hdc, 2) };
        if ok == 0 {
            let ok_fallback = unsafe { PrintWindow(hwnd, full.hdc, 0) };
            if ok_fallback == 0 {
                return Err(String::from("PrintWindow failed"));
            }
        }

        // Trim Windows 10/11 invisible resize margins via DWMWA_EXTENDED_FRAME_BOUNDS (9)
        let mut frame_rc = win_rc;
        let dwm_dll = to_wide("dwmapi.dll");
        let h_dwm = unsafe { LoadLibraryExW(dwm_dll.as_ptr(), 0, LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if h_dwm != 0 {
            let sym = unsafe { GetProcAddress(h_dwm, c"DwmGetWindowAttribute".as_ptr().cast()) };
            if !sym.is_null() {
                let get_attr: unsafe extern "system" fn(
                    isize,
                    u32,
                    *mut c_void,
                    u32,
                ) -> i32 = unsafe { transmute_copy(&sym) };
                let mut ext = RECT::default();
                let hr = unsafe {
                    get_attr(
                        hwnd,
                        9, // DWMWA_EXTENDED_FRAME_BOUNDS
                        (&mut ext as *mut RECT).cast(),
                        size_of::<RECT>() as u32,
                    )
                };
                if hr == 0 && ext.right > ext.left && ext.bottom > ext.top {
                    frame_rc = ext;
                }
            }
        }

        let crop_x = (frame_rc.left - win_rc.left).clamp(0, win_w - 1);
        let crop_y = (frame_rc.top - win_rc.top).clamp(0, win_h - 1);
        let crop_w = (frame_rc.right - frame_rc.left).clamp(1, win_w - crop_x);
        let crop_h = (frame_rc.bottom - frame_rc.top).clamp(1, win_h - crop_y);

        let cropped = Self::new(0, crop_w, crop_h)
            .ok_or_else(|| String::from("failed allocating cropped capture canvas"))?;
        unsafe {
            BitBlt(
                cropped.hdc,
                0,
                0,
                crop_w,
                crop_h,
                full.hdc,
                crop_x,
                crop_y,
                SRCCOPY,
            );
        }
        cropped.save_rounded_window_png(out_path, 8.0, Color::rgb(140, 140, 140))
    }
}

impl Drop for FluentCanvas {
    fn drop(&mut self) {
        unsafe {
            if let Some(api) = gdiplus() {
                if !self.gp_path.is_null() {
                    let _ = (api.delete_path)(self.gp_path);
                }
                if !self.gp_pen.is_null() {
                    let _ = (api.delete_pen)(self.gp_pen);
                }
                if !self.gp_brush.is_null() {
                    let _ = (api.delete_brush)(self.gp_brush);
                }
                if !self.gp.is_null() {
                    let _ = (api.delete_graphics)(self.gp);
                }
            }
            if self.old_bm != 0 {
                SelectObject(self.hdc, self.old_bm);
            }
            if self.hbm != 0 {
                DeleteObject(self.hbm);
            }
            if self.hdc != 0 {
                DeleteDC(self.hdc);
            }
        }
    }
}

/// Measures single-line pixel width of `text` in `font` without allocating an offscreen DIB.
pub fn measure_singleline_text_px(text: &str, font: isize) -> i32 {
    if text.is_empty() {
        return 0;
    }
    SCRATCH_DC.with(|scratch| {
        let dc = scratch.0;
        if dc == 0 {
            return 0;
        }
        with_utf16_slice(text, |wide| {
            let mut rc = RECT::default();
            unsafe {
                let prev = if font != 0 { SelectObject(dc, font) } else { 0 };
                DrawTextW(
                    dc,
                    wide.as_ptr(),
                    wide.len() as i32,
                    &mut rc,
                    DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX,
                );
                if prev != 0 {
                    SelectObject(dc, prev);
                }
            }
            (rc.right - rc.left).max(0)
        })
    })
}

fn measure_multiline_text_px(text: &str, font: isize, max_width: i32) -> (i32, i32) {
    if text.is_empty() || max_width <= 0 {
        return (0, 0);
    }
    SCRATCH_DC.with(|scratch| {
        let dc = scratch.0;
        if dc == 0 {
            return (0, 0);
        }
        with_utf16_slice(text, |wide| {
            let mut rc = rect(0, 0, max_width, 0);
            unsafe {
                let prev = if font != 0 { SelectObject(dc, font) } else { 0 };
                DrawTextW(
                    dc,
                    wide.as_ptr(),
                    wide.len() as i32,
                    &mut rc,
                    DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX,
                );
                if prev != 0 {
                    SelectObject(dc, prev);
                }
            }
            ((rc.right - rc.left).max(0), (rc.bottom - rc.top).max(0))
        })
    })
}

// ─── Top-Level Non-Activating `WS_POPUP` Fluent Tooltip Window ───────────────

const FLUENT_TIP_CLASS_NAME: &str = "VeloMountFluentTipWnd";
const WM_MOUSEACTIVATE: u32 = 0x0021;
const MA_NOACTIVATE: isize = 3;
static TIP_CLASS_REGISTERED: AtomicBool = AtomicBool::new(false);

struct TipWndData {
    text: String,
    font: isize,
    palette: FluentPalette,
    dpi: u32,
}

/// Independent top-level (`WS_POPUP` + `WS_EX_TOPMOST | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT`)
/// Windows 11 Fluent tooltip window.
///
/// Because it is a top-level popup rather than painted onto the parent window's `WS_CLIPCHILDREN`
/// DC, native Win32 child `EDIT` controls never punch through or clip the tooltip surface, and
/// `Drop` destroys the popup `HWND` automatically when the Settings window closes.
pub struct FluentTooltipPopup {
    hwnd: isize,
}

impl FluentTooltipPopup {
    pub const fn new() -> Self {
        Self { hwnd: 0 }
    }

    pub fn hwnd(&self) -> isize {
        if self.hwnd != 0 && unsafe { IsWindow(self.hwnd) } != 0 {
            self.hwnd
        } else {
            0
        }
    }

    fn ensure_window(&mut self, owner_hwnd: isize) -> isize {
        if self.hwnd != 0 && unsafe { IsWindow(self.hwnd) } != 0 {
            return self.hwnd;
        }
        let h_inst = unsafe { GetModuleHandleW(core::ptr::null()) };
        let cls_w = to_wide(FLUENT_TIP_CLASS_NAME);
        if !TIP_CLASS_REGISTERED.swap(true, Ordering::SeqCst) {
            let wc = WNDCLASSEXW {
                cb_size: size_of::<WNDCLASSEXW>() as u32,
                style: 0,
                lpfn_wnd_proc: Some(fluent_tip_wnd_proc),
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: h_inst,
                h_icon: 0,
                h_cursor: unsafe { LoadCursorW(0, IDC_ARROW) },
                hbr_background: 0,
                lpsz_menu_name: core::ptr::null(),
                lpsz_class_name: cls_w.as_ptr(),
                h_icon_sm: 0,
            };
            unsafe {
                crate::win32_ui::RegisterClassExW(&wc);
            }
        }

        let empty = [0u16];
        // Owned `WS_POPUP` (`h_wnd_parent = owner_hwnd`): Windows always places an owned popup
        // strictly above its owner window (and all of the owner's `WS_CHILD` `EDIT` controls)
        // without intruding over unrelated foreground apps when VeloMount is in the background.
        let ex_style = WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT;
        let h = unsafe {
            CreateWindowExW(
                ex_style,
                cls_w.as_ptr(),
                empty.as_ptr(),
                WS_POPUP,
                0,
                0,
                10,
                10,
                owner_hwnd,
                0,
                h_inst,
                core::ptr::null_mut(),
            )
        };
        if h != 0 {
            let data = Box::into_raw(Box::new(TipWndData {
                text: String::new(),
                font: 0,
                palette: FluentPalette::dark(),
                dpi: 96,
            }));
            unsafe {
                SetWindowLongPtrW(h, GWLP_USERDATA, data as isize);
            }
        }
        self.hwnd = h;
        h
    }

    pub fn show(
        &mut self,
        owner_hwnd: isize,
        anchor_client_rc: RECT,
        text: &str,
        font: isize,
        palette: &FluentPalette,
        dpi: u32,
    ) {
        if owner_hwnd == 0 || text.trim().is_empty() {
            self.hide();
            return;
        }
        let tip_h = self.ensure_window(owner_hwnd);
        if tip_h == 0 {
            return;
        }

        let pad_x = scale_dpi(12, dpi);
        let pad_y = scale_dpi(7, dpi);
        let max_txt_w = scale_dpi(440, dpi);
        let (tw, th) = measure_multiline_text_px(text, font, max_txt_w);
        if tw <= 0 || th <= 0 {
            self.hide();
            return;
        }
        // Add ClearType glyph overhangslack (+4 logical px) so the final word never wraps by 1px
        let slack_x = scale_dpi(4, dpi).max(3);
        let slack_y = scale_dpi(2, dpi).max(1);
        let win_w = (tw + slack_x + pad_x * 2).max(scale_dpi(36, dpi));
        let win_h = (th + slack_y + pad_y * 2).max(scale_dpi(26, dpi));

        let mut tl = POINT {
            x: anchor_client_rc.left,
            y: anchor_client_rc.top,
        };
        let mut br = POINT {
            x: anchor_client_rc.right,
            y: anchor_client_rc.bottom,
        };
        let mut owner_rc = RECT::default();
        unsafe {
            ClientToScreen(owner_hwnd, &mut tl);
            ClientToScreen(owner_hwnd, &mut br);
            GetWindowRect(owner_hwnd, &mut owner_rc);
        }

        let work = monitor_work_area_for_window(owner_hwnd);
        let margin = scale_dpi(10, dpi);
        let gap = scale_dpi(6, dpi);
        // Prefer clamping horizontally inside the owner window frame so right-edge buttons (`[?]`, `🗑`)
        // align neatly inward instead of hanging outside the window edge.
        let bound_left = if owner_rc.right - owner_rc.left >= win_w + margin * 2 {
            (owner_rc.left + margin).max(work.left + margin)
        } else {
            work.left + margin
        };
        let bound_right = if owner_rc.right - owner_rc.left >= win_w + margin * 2 {
            (owner_rc.right - margin).min(work.right - margin)
        } else {
            work.right - margin
        };
        let anchor_cx = (tl.x + br.x) / 2;
        let max_x = (bound_right - win_w).max(bound_left);
        let x = (anchor_cx - win_w / 2).clamp(bound_left, max_x);
        let below_y = br.y + gap;
        let y = if below_y + win_h <= work.bottom - margin {
            below_y
        } else {
            (tl.y - win_h - gap).max(work.top + margin)
        };

        let ptr = unsafe { GetWindowLongPtrW(tip_h, GWLP_USERDATA) } as *mut TipWndData;
        if !ptr.is_null() {
            let d = unsafe { &mut *ptr };
            d.text.clear();
            d.text.push_str(text);
            d.font = font;
            d.palette = *palette;
            d.dpi = dpi;
        }

        apply_win11_tooltip_theme(tip_h, palette);
        const HWND_TOP: isize = 0;
        unsafe {
            SetWindowPos(
                tip_h,
                HWND_TOP,
                x,
                y,
                win_w,
                win_h,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            InvalidateRect(tip_h, core::ptr::null(), 0);
            UpdateWindow(tip_h);
        }
    }

    pub fn hide(&self) {
        if self.hwnd != 0 && unsafe { IsWindow(self.hwnd) } != 0 {
            unsafe {
                ShowWindow(self.hwnd, SW_HIDE);
            }
        }
    }
}

impl Drop for FluentTooltipPopup {
    fn drop(&mut self) {
        if self.hwnd != 0 && unsafe { IsWindow(self.hwnd) } != 0 {
            unsafe {
                DestroyWindow(self.hwnd);
            }
        }
        self.hwnd = 0;
    }
}

pub fn monitor_work_area_for_window(hwnd: isize) -> RECT {
    let hmon = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    if hmon != 0 {
        let mut mi = MONITORINFO {
            cb_size: size_of::<MONITORINFO>() as u32,
            ..MONITORINFO::default()
        };
        if unsafe { GetMonitorInfoW(hmon, &mut mi) } != 0
            && mi.rc_work.right > mi.rc_work.left
            && mi.rc_work.bottom > mi.rc_work.top
        {
            return mi.rc_work;
        }
    }
    rect(
        0,
        0,
        unsafe { GetSystemMetrics(0) }.max(800),
        unsafe { GetSystemMetrics(1) }.max(600),
    )
}

unsafe extern "system" fn fluent_tip_wnd_proc(
    hwnd: isize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    catch_wndproc("fluent_tip_wnd_proc", || {
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut TipWndData;
        match msg {
            WM_NCHITTEST => HTTRANSPARENT,
            WM_MOUSEACTIVATE => MA_NOACTIVATE,
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                let mut ps: PAINTSTRUCT = unsafe { zeroed() };
                let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
                if hdc != 0 && !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    let mut crc = RECT::default();
                    unsafe {
                        GetClientRect(hwnd, &mut crc);
                    }
                    if let Some(cv) = FluentCanvas::new(hdc, crc.right, crc.bottom) {
                        let p = &st.palette;
                        let pad_x = scale_dpi(12, st.dpi);
                        let pad_y = scale_dpi(7, st.dpi);
                        cv.fill_rect(crc, p.tooltip_bg);
                        // Crisp 1px inner border fallback for Windows 10 (harmless under Win11 DWM border)
                        cv.stroke_round_rect_f(
                            0.5,
                            0.5,
                            (crc.right as f32 - 1.0).max(1.0),
                            (crc.bottom as f32 - 1.0).max(1.0),
                            (scale_dpi(4, st.dpi) as f32 - 0.5).max(0.0),
                            p.tooltip_border,
                            1.0,
                        );
                        let txt_rc = rect(
                            pad_x,
                            pad_y,
                            (crc.right - pad_x * 2).max(8),
                            (crc.bottom - pad_y * 2).max(8),
                        );
                        cv.draw_text(txt_rc, &st.text, st.font, p.text_primary, DT_LEFT | DT_WORDBREAK);
                        cv.present_to(hdc);
                    }
                }
                if hdc != 0 {
                    unsafe {
                        EndPaint(hwnd, &ps);
                    }
                }
                0
            }
            WM_NCDESTROY => {
                let raw = unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) } as *mut TipWndData;
                if !raw.is_null() {
                    unsafe {
                        drop(Box::from_raw(raw));
                    }
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gdiplus_offscreen_canvas_and_fluent_icon_probe_work_cleanly() {
        assert!(gdiplus().is_some(), "System32 gdiplus.dll must initialize cleanly");
        let dark = FluentPalette::dark();
        let fonts = FluentFonts::new(96);
        assert_ne!(fonts.icon_md, 0, "Windows 10/11 must have Segoe Fluent Icons or Segoe MDL2 Assets");

        let mut bits_check = false;
        if let Some(canvas) = FluentCanvas::new(0, 260, 120) {
            canvas.fill_rect(rect(0, 0, 260, 120), dark.bg_card);
            canvas.draw_textbox_chrome(rect(20, 20, 200, 30), false, false, true, &dark, 96);
            canvas.draw_textbox_chrome(rect(20, 60, 200, 30), true, false, true, &dark, 96);
            canvas.draw_icon_text_button(
                rect(20, 92, 120, 26),
                ICON_PLAY,
                "연결",
                ButtonStyle::Accent,
                false,
                false,
                true,
                &fonts,
                true,
                &dark,
                96,
            );
            canvas.draw_caption_button(rect(168, 0, 46, 42), false, true, false, true, &fonts, &dark);
            canvas.draw_caption_button(rect(214, 0, 46, 42), true, true, false, true, &fonts, &dark);
            let track = rect(248, 10, 8, 100);
            let thumb = compute_scrollbar_thumb_rect(track, 400, 100, 200, 24)
                .expect("overflowing content must produce thumb rect");
            assert!(thumb.top > track.top && thumb.bottom < track.bottom);
            assert!(compute_scrollbar_thumb_rect(track, 80, 100, 0, 24).is_none());
            canvas.draw_scrollbar(track, thumb, true, &dark, 96);
            canvas.draw_drop_indicator(20, 230, 56, dark.accent_indicator, 96);
            bits_check = true;
        }
        assert!(bits_check);
    }
}
