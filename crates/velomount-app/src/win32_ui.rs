// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Minimal native Win32 FFI declarations (`user32`, `gdi32`, `shell32`, `comctl32`, `comdlg32`,
//! `crypt32`, `kernel32`), ComCtl32 v6 visual styles activation, Per-Monitor DPI v2 scaling,
//! programmatic tray icon rendering, and `catch_unwind` WndProc guards.

#![allow(
    non_snake_case,
    non_camel_case_types,
    dead_code,
    clippy::upper_case_acronyms
)]

use core::ffi::c_void;
use core::mem::{size_of, zeroed};
use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;

// ─── Custom Application Window Messages ──────────────────────────────────────
pub const WM_APP: u32 = 0x8000;
pub const WM_APP_TRAY_ICON: u32 = WM_APP + 1;
pub const WM_APP_SHOW_SETTINGS: u32 = WM_APP + 2;
pub const WM_APP_MOUNT_UPDATED: u32 = WM_APP + 3;
pub const WM_APP_NOTIFICATION: u32 = WM_APP + 4;
pub const WM_APP_OAUTH_DONE: u32 = WM_APP + 5;
pub const WM_APP_TEST_CONN_DONE: u32 = WM_APP + 6;
pub const WM_APP_UPDATE_CHECK_DONE: u32 = WM_APP + 7;
pub const WM_APP_MDNS_DONE: u32 = WM_APP + 8;
pub const WM_APP_TLS_PROMPT: u32 = WM_APP + 9;
pub const NIN_BALLOONUSERCLICK: u32 = 0x0405;

// ─── Standard Win32 Window Constants ─────────────────────────────────────────
pub const WM_CREATE: u32 = 0x0001;
pub const WM_DESTROY: u32 = 0x0002;
pub const WM_SIZE: u32 = 0x0005;
pub const WM_ACTIVATE: u32 = 0x0006;
pub const WM_PAINT: u32 = 0x000F;
pub const WM_CLOSE: u32 = 0x0010;
pub const WM_QUERYENDSESSION: u32 = 0x0011;
pub const WM_QUIT: u32 = 0x0012;
pub const WM_ERASEBKGND: u32 = 0x0014;
pub const WM_ENDSESSION: u32 = 0x0016;
pub const WM_SETTINGCHANGE: u32 = 0x001A;
pub const WM_SETCURSOR: u32 = 0x0020;
pub const WM_GETMINMAXINFO: u32 = 0x0024;
pub const WM_SETFONT: u32 = 0x0030;
pub const WM_NOTIFY: u32 = 0x004E;
pub const WM_NCDESTROY: u32 = 0x0082;
pub const WM_NCCALCSIZE: u32 = 0x0083;
pub const WM_NCHITTEST: u32 = 0x0084;
pub const WM_NCACTIVATE: u32 = 0x0086;
pub const WM_NCMOUSEMOVE: u32 = 0x00A0;
pub const WM_KEYDOWN: u32 = 0x0100;
pub const WM_SYSKEYDOWN: u32 = 0x0104;
pub const WM_COMMAND: u32 = 0x0111;
pub const WM_TIMER: u32 = 0x0113;
pub const WM_CTLCOLOREDIT: u32 = 0x0133;
pub const WM_CTLCOLORSTATIC: u32 = 0x0138;
pub const WM_MOUSEMOVE: u32 = 0x0200;
pub const WM_LBUTTONDOWN: u32 = 0x0201;
pub const WM_LBUTTONUP: u32 = 0x0202;
pub const WM_LBUTTONDBLCLK: u32 = 0x0203;
pub const WM_RBUTTONUP: u32 = 0x0205;
pub const WM_MOUSEWHEEL: u32 = 0x020A;
pub const WM_CAPTURECHANGED: u32 = 0x0215;
pub const WM_POWERBROADCAST: u32 = 0x0218;
pub const WM_EXITSIZEMOVE: u32 = 0x0232;
pub const SIZE_RESTORED: usize = 0;
pub const PBT_APMRESUMESUSPEND: usize = 0x0007;
pub const PBT_APMRESUMEAUTOMATIC: usize = 0x0012;
pub const WM_MOUSELEAVE: u32 = 0x02A3;
pub const WM_DPICHANGED: u32 = 0x02E0;
pub const WM_CONTEXTMENU: u32 = 0x007B;

pub const WS_OVERLAPPED: u32 = 0x0000_0000;
pub const WS_CAPTION: u32 = 0x00C0_0000;
pub const WS_SYSMENU: u32 = 0x0008_0000;
pub const WS_THICKFRAME: u32 = 0x0004_0000;
pub const WS_MINIMIZEBOX: u32 = 0x0002_0000;
pub const WS_VISIBLE: u32 = 0x1000_0000;
pub const WS_CHILD: u32 = 0x4000_0000;
pub const WS_TABSTOP: u32 = 0x0001_0000;
pub const WS_BORDER: u32 = 0x0080_0000;
pub const WS_VSCROLL: u32 = 0x0020_0000;
pub const WS_DISABLED: u32 = 0x0800_0000;
pub const WS_CLIPCHILDREN: u32 = 0x0200_0000;
pub const WS_POPUP: u32 = 0x8000_0000;

pub const WS_EX_DLGMODALFRAME: u32 = 0x0000_0001;
pub const WS_EX_TOPMOST: u32 = 0x0000_0008;
pub const WS_EX_TRANSPARENT: u32 = 0x0000_0020;
pub const WS_EX_TOOLWINDOW: u32 = 0x0000_0080;
pub const WS_EX_CLIENTEDGE: u32 = 0x0000_0200;
pub const WS_EX_CONTROLPARENT: u32 = 0x0001_0000;
pub const WS_EX_APPWINDOW: u32 = 0x0004_0000;
pub const WS_EX_NOACTIVATE: u32 = 0x0800_0000;

pub const HWND_TOPMOST: isize = -1;
pub const SWP_NOSIZE: u32 = 0x0001;
pub const SWP_NOMOVE: u32 = 0x0002;
pub const SWP_NOZORDER: u32 = 0x0004;
pub const SWP_NOACTIVATE: u32 = 0x0010;
pub const SWP_FRAMECHANGED: u32 = 0x0020;
pub const SWP_SHOWWINDOW: u32 = 0x0040;

pub const HTTRANSPARENT: isize = -1;
pub const HTCLIENT: isize = 1;
pub const HTCAPTION: isize = 2;
pub const HTSYSMENU: isize = 3;
pub const HTLEFT: isize = 10;
pub const HTRIGHT: isize = 11;
pub const HTTOP: isize = 12;
pub const HTTOPLEFT: isize = 13;
pub const HTTOPRIGHT: isize = 14;
pub const HTBOTTOM: isize = 15;
pub const HTBOTTOMLEFT: isize = 16;
pub const HTBOTTOMRIGHT: isize = 17;

// Virtual-key codes
pub const VK_RETURN: usize = 0x0D;
pub const VK_CONTROL: i32 = 0x11;
pub const VK_MENU: i32 = 0x12;
pub const VK_ESCAPE: usize = 0x1B;
pub const VK_SPACE: usize = 0x20;
pub const VK_PRIOR: usize = 0x21;
pub const VK_NEXT: usize = 0x22;
pub const VK_END: usize = 0x23;
pub const VK_HOME: usize = 0x24;
pub const VK_UP: usize = 0x26;
pub const VK_DOWN: usize = 0x28;
pub const VK_DELETE: usize = 0x2E;
pub const VK_N: usize = 0x4E;
pub const VK_F5: usize = 0x74;

// ComCtl32 Tooltip constants (`tooltips_class32`)
pub const WM_USER: u32 = 0x0400;
pub const TTS_ALWAYSTIP: u32 = 0x01;
pub const TTS_NOPREFIX: u32 = 0x02;
pub const TTF_IDISHWND: u32 = 0x0001;
pub const TTF_SUBCLASS: u32 = 0x0010;
pub const TTM_SETDELAYTIME: u32 = WM_USER + 3;
pub const TTM_SETMAXTIPWIDTH: u32 = WM_USER + 24;
pub const TTM_SETTITLEW: u32 = WM_USER + 33;
pub const TTM_ADDTOOLW: u32 = WM_USER + 50;
pub const TTM_UPDATETIPTEXTW: u32 = WM_USER + 57;
pub const TTDT_AUTOPOP: usize = 2;
pub const TTDT_INITIAL: usize = 3;
pub const TTI_NONE: usize = 0;
pub const TTI_INFO: usize = 1;

// Control styles
pub const BS_PUSHBUTTON: u32 = 0x0000;
pub const BS_DEFPUSHBUTTON: u32 = 0x0001;
pub const BS_AUTOCHECKBOX: u32 = 0x0003;
pub const BS_GROUPBOX: u32 = 0x0007;
pub const BM_GETCHECK: u32 = 0x00F0;
pub const BM_SETCHECK: u32 = 0x00F1;
pub const BST_UNCHECKED: usize = 0;
pub const BST_CHECKED: usize = 1;
pub const BN_CLICKED: u16 = 0;

pub const ES_AUTOHSCROLL: u32 = 0x0080;
pub const ES_AUTOVSCROLL: u32 = 0x0040;
pub const ES_PASSWORD: u32 = 0x0020;
pub const ES_READONLY: u32 = 0x0800;
pub const ES_MULTILINE: u32 = 0x0004;
pub const ES_WANTRETURN: u32 = 0x1000;
pub const EM_SETCUEBANNER: u32 = 0x1501;
pub const EN_SETFOCUS: u16 = 0x0100;
pub const EN_KILLFOCUS: u16 = 0x0200;
pub const EN_CHANGE: u16 = 0x0300;

pub const CBS_DROPDOWNLIST: u32 = 0x0003;
pub const CBN_SELCHANGE: u16 = 1;
pub const CB_ADDSTRING: u32 = 0x0143;
pub const CB_GETCURSEL: u32 = 0x0147;
pub const CB_SETCURSEL: u32 = 0x014E;
pub const CB_RESETCONTENT: u32 = 0x014B;

// ListView constants
pub const LVS_REPORT: u32 = 0x0001;
pub const LVS_SINGLESEL: u32 = 0x0004;
pub const LVS_SHOWSELALWAYS: u32 = 0x0008;
pub const LVS_NOSORTHEADER: u32 = 0x8000;
pub const LVM_FIRST: u32 = 0x1000;
pub const LVM_DELETEALLITEMS: u32 = LVM_FIRST + 9;
pub const LVM_GETNEXTITEM: u32 = LVM_FIRST + 12;
pub const LVM_SETEXTENDEDLISTVIEWSTYLE: u32 = LVM_FIRST + 54;
pub const LVM_INSERTITEMW: u32 = LVM_FIRST + 77;
pub const LVM_SETITEMW: u32 = LVM_FIRST + 76;
pub const LVM_INSERTCOLUMNW: u32 = LVM_FIRST + 97;
pub const LVM_SETITEMSTATE: u32 = LVM_FIRST + 43;
pub const LVS_EX_FULLROWSELECT: usize = 0x0000_0020;
pub const LVS_EX_GRIDLINES: usize = 0x0000_0001;
pub const LVS_EX_DOUBLEBUFFER: usize = 0x0001_0000;
pub const LVCF_FMT: u32 = 0x0001;
pub const LVCF_WIDTH: u32 = 0x0002;
pub const LVCF_TEXT: u32 = 0x0004;
pub const LVCFMT_LEFT: i32 = 0x0000;
pub const LVIF_TEXT: u32 = 0x0001;
pub const LVIF_STATE: u32 = 0x0008;
pub const LVIS_SELECTED: u32 = 0x0002;
pub const LVIS_FOCUSED: u32 = 0x0001;
pub const LVNI_SELECTED: isize = 0x0002;
pub const LVN_ITEMCHANGED: i32 = -101;

// ShowWindow / Menu / MessageBox / Shell_NotifyIcon constants
pub const SW_HIDE: i32 = 0;
pub const SW_SHOWNOACTIVATE: i32 = 4;
pub const SW_SHOW: i32 = 5;
pub const SW_MINIMIZE: i32 = 6;
pub const SW_RESTORE: i32 = 9;
pub const MONITOR_DEFAULTTOPRIMARY: u32 = 1;
pub const MONITOR_DEFAULTTONEAREST: u32 = 2;
pub const COLOR_WINDOW: isize = 5;
pub const COLOR_BTNFACE: isize = 15;
pub const IDC_ARROW: *const u16 = 32512usize as *const u16;
pub const IDC_HAND: *const u16 = 32649usize as *const u16;
pub const GWL_STYLE: i32 = -16;
pub const GWLP_USERDATA: i32 = -21;

pub const TME_LEAVE: u32 = 0x0000_0002;
pub const SRCCOPY: u32 = 0x00CC_0020;
pub const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

pub const DT_LEFT: u32 = 0x0000;
pub const DT_CENTER: u32 = 0x0001;
pub const DT_RIGHT: u32 = 0x0002;
pub const DT_VCENTER: u32 = 0x0004;
pub const DT_WORDBREAK: u32 = 0x0010;
pub const DT_SINGLELINE: u32 = 0x0020;
pub const DT_CALCRECT: u32 = 0x0400;
pub const DT_NOPREFIX: u32 = 0x0800;
pub const DT_END_ELLIPSIS: u32 = 0x8000;

pub const MF_STRING: u32 = 0x0000;
pub const MF_SEPARATOR: u32 = 0x0800;
pub const MF_GRAYED: u32 = 0x0001;
pub const MF_CHECKED: u32 = 0x0008;
pub const TPM_LEFTALIGN: u32 = 0x0000;
pub const TPM_TOPALIGN: u32 = 0x0000;
pub const TPM_RIGHTBUTTON: u32 = 0x0002;
pub const TPM_BOTTOMALIGN: u32 = 0x0020;
pub const TPM_RETURNCMD: u32 = 0x0100;

pub const NIM_ADD: u32 = 0x0000_0000;
pub const NIM_MODIFY: u32 = 0x0000_0001;
pub const NIM_DELETE: u32 = 0x0000_0002;
pub const NIF_MESSAGE: u32 = 0x0000_0001;
pub const NIF_ICON: u32 = 0x0000_0002;
pub const NIF_TIP: u32 = 0x0000_0004;
pub const NIF_INFO: u32 = 0x0000_0010;
pub const NIIF_INFO: u32 = 0x0000_0001;
pub const NIIF_WARNING: u32 = 0x0000_0002;
pub const NIIF_ERROR: u32 = 0x0000_0003;
pub const NIIF_NOSOUND: u32 = 0x0000_0010;

// Registry & SHBrowseForFolder / SHChangeNotify constants
pub const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
pub const DELETE: u32 = 0x0001_0000;
pub const KEY_READ: u32 = 0x0002_0019;
pub const KEY_SET_VALUE: u32 = 0x0000_0002;
pub const KEY_WRITE: u32 = 0x0002_0006;
pub const REG_SZ: u32 = 1;
pub const REG_DWORD: u32 = 4;
pub const ERROR_FILE_NOT_FOUND: i32 = 2;
pub const ERROR_NO_MORE_ITEMS: i32 = 259;
pub const BIF_RETURNONLYFSDIRS: u32 = 0x0000_0001;
pub const BIF_NEWDIALOGSTYLE: u32 = 0x0000_0040;
pub const SHCNE_UPDATEITEM: i32 = 0x0000_2000;
pub const SHCNE_ASSOCCHANGED: i32 = 0x0800_0000;
pub const SHCNF_IDLIST: u32 = 0x0000;
pub const SHCNF_PATHW: u32 = 0x0005;
pub const SHCNF_FLUSHNOWAIT: u32 = 0x3000;

pub const MB_OK: u32 = 0x0000_0000;
pub const MB_YESNO: u32 = 0x0000_0004;
pub const MB_ICONINFORMATION: u32 = 0x0000_0040;
pub const MB_ICONQUESTION: u32 = 0x0000_0020;
pub const MB_ICONWARNING: u32 = 0x0000_0030;
pub const MB_ICONERROR: u32 = 0x0000_0010;
pub const MB_DEFBUTTON2: u32 = 0x0000_0100;
pub const IDYES: i32 = 6;

pub const ERROR_ALREADY_EXISTS: u32 = 183;
pub const HWND_BROADCAST: isize = 0xFFFF;
pub const HWND_MESSAGE: isize = -3;
pub const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

// ─── ABI Structures ──────────────────────────────────────────────────────────

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct POINT {
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RECT {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
pub struct NCCALCSIZE_PARAMS {
    pub rgrc: [RECT; 3],
    pub lppos: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MINMAXINFO {
    pub pt_reserved: POINT,
    pub pt_max_size: POINT,
    pub pt_max_position: POINT,
    pub pt_min_track_size: POINT,
    pub pt_max_track_size: POINT,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MONITORINFO {
    pub cb_size: u32,
    pub rc_monitor: RECT,
    pub rc_work: RECT,
    pub dw_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WNDCLASSEXW {
    pub cb_size: u32,
    pub style: u32,
    pub lpfn_wnd_proc: Option<unsafe extern "system" fn(isize, u32, usize, isize) -> isize>,
    pub cb_cls_extra: i32,
    pub cb_wnd_extra: i32,
    pub h_instance: isize,
    pub h_icon: isize,
    pub h_cursor: isize,
    pub hbr_background: isize,
    pub lpsz_menu_name: *const u16,
    pub lpsz_class_name: *const u16,
    pub h_icon_sm: isize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MSG {
    pub hwnd: isize,
    pub message: u32,
    pub w_param: usize,
    pub l_param: isize,
    pub time: u32,
    pub pt: POINT,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NOTIFYICONDATAW {
    pub cb_size: u32,
    pub h_wnd: isize,
    pub u_id: u32,
    pub u_flags: u32,
    pub u_callback_message: u32,
    pub h_icon: isize,
    pub sz_tip: [u16; 128],
    pub dw_state: u32,
    pub dw_state_mask: u32,
    pub sz_info: [u16; 256],
    pub u_timeout_or_version: u32,
    pub sz_info_title: [u16; 64],
    pub dw_info_flags: u32,
    pub guid_item: [u8; 16],
    pub h_balloon_icon: isize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NMHDR {
    pub hwnd_from: isize,
    pub id_from: usize,
    pub code: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct NMLISTVIEW {
    pub hdr: NMHDR,
    pub i_item: i32,
    pub i_sub_item: i32,
    pub u_new_state: u32,
    pub u_old_state: u32,
    pub u_changed: u32,
    pub pt_action: POINT,
    pub l_param: isize,
}

#[repr(C)]
pub struct LVCOLUMNW {
    pub mask: u32,
    pub fmt: i32,
    pub cx: i32,
    pub psz_text: *mut u16,
    pub cch_text_max: i32,
    pub i_sub_item: i32,
    pub i_image: i32,
    pub i_order: i32,
    pub cx_min: i32,
    pub cx_default: i32,
    pub cx_ideal: i32,
}

#[repr(C)]
pub struct LVITEMW {
    pub mask: u32,
    pub i_item: i32,
    pub i_sub_item: i32,
    pub state: u32,
    pub state_mask: u32,
    pub psz_text: *mut u16,
    pub cch_text_max: i32,
    pub i_image: i32,
    pub l_param: isize,
    pub i_indent: i32,
    pub i_group_id: i32,
    pub c_columns: u32,
    pub pu_columns: *mut u32,
    pub pi_col_fmt: *mut i32,
    pub i_group: i32,
}

#[repr(C)]
pub struct INITCOMMONCONTROLSEX {
    pub dw_size: u32,
    pub dw_icc: u32,
}

#[repr(C)]
pub struct TTTOOLINFOW {
    pub cb_size: u32,
    pub u_flags: u32,
    pub hwnd: isize,
    pub u_id: usize,
    pub rect: RECT,
    pub hinst: isize,
    pub lpsz_text: *mut u16,
    pub l_param: isize,
    pub lp_reserved: *mut c_void,
}

pub const TTTOOLINFOW_V1_SIZE: u32 = 56;

#[repr(C)]
pub struct ACTCTXW {
    pub cb_size: u32,
    pub dw_flags: u32,
    pub lp_source: *const u16,
    pub w_processor_architecture: u16,
    pub w_lang_id: u16,
    pub lp_assembly_directory: *const u16,
    pub lp_resource_name: *const u16,
    pub lp_application_name: *const u16,
    pub h_module: isize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DATA_BLOB {
    pub cb_data: u32,
    pub pb_data: *mut u8,
}

#[repr(C)]
pub struct BITMAPINFOHEADER {
    pub bi_size: u32,
    pub bi_width: i32,
    pub bi_height: i32,
    pub bi_planes: u16,
    pub bi_bit_count: u16,
    pub bi_compression: u32,
    pub bi_size_image: u32,
    pub bi_x_pels_per_meter: i32,
    pub bi_y_pels_per_meter: i32,
    pub bi_clr_used: u32,
    pub bi_clr_important: u32,
}

#[repr(C)]
pub struct ICONINFO {
    pub f_icon: i32,
    pub x_hotspot: u32,
    pub y_hotspot: u32,
    pub hbm_mask: isize,
    pub hbm_color: isize,
}

#[repr(C)]
pub struct OPENFILENAMEW {
    pub l_struct_size: u32,
    pub hwnd_owner: isize,
    pub h_instance: isize,
    pub lpstr_filter: *const u16,
    pub lpstr_custom_filter: *mut u16,
    pub n_max_cust_filter: u32,
    pub n_filter_index: u32,
    pub lpstr_file: *mut u16,
    pub n_max_file: u32,
    pub lpstr_file_title: *mut u16,
    pub n_max_file_title: u32,
    pub lpstr_initial_dir: *const u16,
    pub lpstr_title: *const u16,
    pub flags: u32,
    pub n_file_offset: u16,
    pub n_file_extension: u16,
    pub lpstr_def_ext: *const u16,
    pub l_cust_data: isize,
    pub lpfn_hook: *const c_void,
    pub lp_template_name: *const u16,
    pub pv_reserved: *mut c_void,
    pub dw_reserved: u32,
    pub flags_ex: u32,
}

#[repr(C)]
pub struct BROWSEINFOW {
    pub hwnd_owner: isize,
    pub pidl_root: *const c_void,
    pub psz_display_name: *mut u16,
    pub lpsz_title: *const u16,
    pub ul_flags: u32,
    pub lpfn: *const c_void,
    pub l_param: isize,
    pub i_image: i32,
}

#[repr(C)]
pub struct PROCESS_MEMORY_COUNTERS {
    pub cb: u32,
    pub page_fault_count: u32,
    pub peak_working_set_size: usize,
    pub working_set_size: usize,
    pub quota_peak_paged_pool_usage: usize,
    pub quota_paged_pool_usage: usize,
    pub quota_peak_non_paged_pool_usage: usize,
    pub quota_non_paged_pool_usage: usize,
    pub pagefile_usage: usize,
    pub peak_pagefile_usage: usize,
}

#[repr(C)]
pub struct PAINTSTRUCT {
    pub hdc: isize,
    pub f_erase: i32,
    pub rc_paint: RECT,
    pub f_restore: i32,
    pub f_inc_update: i32,
    pub rgb_reserved: [u8; 32],
}

#[repr(C)]
pub struct TRACKMOUSEEVENT {
    pub cb_size: u32,
    pub dw_flags: u32,
    pub hwnd_track: isize,
    pub dw_hover_time: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SYSTEMTIME {
    pub w_year: u16,
    pub w_month: u16,
    pub w_day_of_week: u16,
    pub w_day: u16,
    pub w_hour: u16,
    pub w_minute: u16,
    pub w_second: u16,
    pub w_milliseconds: u16,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<WNDCLASSEXW>() == 80);
    assert!(size_of::<MSG>() == 48);
    assert!(size_of::<NOTIFYICONDATAW>() == 976);
    assert!(size_of::<ACTCTXW>() == 56);
    assert!(size_of::<DATA_BLOB>() == 16);
    assert!(size_of::<OPENFILENAMEW>() == 152);
    assert!(size_of::<BROWSEINFOW>() == 64);
    assert!(size_of::<PROCESS_MEMORY_COUNTERS>() == 72);
    assert!(size_of::<TTTOOLINFOW>() == 72);
    assert!(size_of::<PAINTSTRUCT>() == 72);
    assert!(size_of::<TRACKMOUSEEVENT>() == 24);
    assert!(size_of::<NCCALCSIZE_PARAMS>() == 56);
    assert!(size_of::<MINMAXINFO>() == 40);
    assert!(size_of::<MONITORINFO>() == 40);
    assert!(size_of::<SYSTEMTIME>() == 16);
};

// ─── External Win32 Libraries ────────────────────────────────────────────────

pub const DRIVE_FIXED: u32 = 3;
pub const DRIVE_REMOTE: u32 = 4;

#[link(name = "kernel32")]
extern "system" {
    pub fn GetModuleHandleW(lp_module_name: *const u16) -> isize;
    pub fn LoadLibraryExW(lp_lib_file_name: *const u16, h_file: isize, dw_flags: u32) -> isize;
    pub fn GetProcAddress(h_module: isize, lp_proc_name: *const u8) -> *const c_void;
    pub fn GetLastError() -> u32;
    pub fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    pub fn CreateMutexW(
        lp_mutex_attributes: *const c_void,
        b_initial_owner: i32,
        lp_name: *const u16,
    ) -> isize;
    pub fn CloseHandle(h_object: isize) -> i32;
    pub fn GetLogicalDrives() -> u32;
    pub fn GetDriveTypeW(lp_root_path_name: *const u16) -> u32;
    pub fn GetUserDefaultUILanguage() -> u16;
    pub fn CreateActCtxW(p_act_ctx: *const ACTCTXW) -> isize;
    pub fn ActivateActCtx(h_act_ctx: isize, lp_cookie: *mut usize) -> i32;
    pub fn GetCurrentProcess() -> isize;
    pub fn K32GetProcessMemoryInfo(
        process: isize,
        ppsmem_counters: *mut PROCESS_MEMORY_COUNTERS,
        cb: u32,
    ) -> i32;
    pub fn SetProcessWorkingSetSize(
        h_process: isize,
        dw_minimum_working_set_size: isize,
        dw_maximum_working_set_size: isize,
    ) -> i32;
    pub fn GetLocalTime(lp_system_time: *mut SYSTEMTIME);
    pub fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> isize;
    pub fn GlobalLock(h_mem: isize) -> *mut c_void;
    pub fn GlobalUnlock(h_mem: isize) -> i32;
    pub fn GlobalFree(h_mem: isize) -> isize;
}

#[link(name = "user32")]
extern "system" {
    pub fn SetProcessDpiAwarenessContext(value: isize) -> i32;
    pub fn GetDpiForSystem() -> u32;
    pub fn GetDpiForWindow(hwnd: isize) -> u32;
    pub fn RegisterClassExW(lpwcx: *const WNDCLASSEXW) -> u16;
    pub fn RegisterWindowMessageW(lp_string: *const u16) -> u32;
    pub fn CreateWindowExW(
        dw_ex_style: u32,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: u32,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        h_wnd_parent: isize,
        h_menu: isize,
        h_instance: isize,
        lp_param: *mut c_void,
    ) -> isize;
    pub fn DestroyWindow(h_wnd: isize) -> i32;
    pub fn ShowWindow(h_wnd: isize, n_cmd_show: i32) -> i32;
    pub fn SetWindowPos(
        h_wnd: isize,
        h_wnd_insert_after: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        u_flags: u32,
    ) -> i32;
    pub fn InvalidateRect(h_wnd: isize, lp_rect: *const RECT, b_erase: i32) -> i32;
    pub fn UpdateWindow(h_wnd: isize) -> i32;
    pub fn OpenClipboard(h_wnd_new_owner: isize) -> i32;
    pub fn EmptyClipboard() -> i32;
    pub fn SetClipboardData(u_format: u32, h_mem: isize) -> isize;
    pub fn CloseClipboard() -> i32;
    pub fn SetForegroundWindow(h_wnd: isize) -> i32;
    pub fn IsWindow(h_wnd: isize) -> i32;
    pub fn IsChild(h_wnd_parent: isize, h_wnd: isize) -> i32;
    pub fn IsIconic(h_wnd: isize) -> i32;
    pub fn IsZoomed(h_wnd: isize) -> i32;
    pub fn MonitorFromWindow(hwnd: isize, dw_flags: u32) -> isize;
    pub fn GetMonitorInfoW(hmonitor: isize, lpmi: *mut MONITORINFO) -> i32;
    pub fn PrintWindow(hwnd: isize, hdc_blt: isize, n_flags: u32) -> i32;
    pub fn GetDC(h_wnd: isize) -> isize;
    pub fn ReleaseDC(h_wnd: isize, h_dc: isize) -> i32;
    pub fn GetWindowRect(h_wnd: isize, lp_rect: *mut RECT) -> i32;
    pub fn GetClientRect(h_wnd: isize, lp_rect: *mut RECT) -> i32;
    pub fn ClientToScreen(h_wnd: isize, lp_point: *mut POINT) -> i32;
    pub fn ScreenToClient(h_wnd: isize, lp_point: *mut POINT) -> i32;
    pub fn AdjustWindowRectEx(
        lp_rect: *mut RECT,
        dw_style: u32,
        b_menu: i32,
        dw_ex_style: u32,
    ) -> i32;
    pub fn BeginPaint(h_wnd: isize, lp_paint: *mut PAINTSTRUCT) -> isize;
    pub fn EndPaint(h_wnd: isize, lp_paint: *const PAINTSTRUCT) -> i32;
    pub fn FillRect(hdc: isize, lprc: *const RECT, hbr: isize) -> i32;
    pub fn DrawTextW(
        hdc: isize,
        lpch_text: *const u16,
        cch_text: i32,
        lprc: *mut RECT,
        format: u32,
    ) -> i32;
    pub fn GetFocus() -> isize;
    pub fn SetFocus(h_wnd: isize) -> isize;
    pub fn GetKeyState(n_virt_key: i32) -> i16;
    pub fn SetCapture(h_wnd: isize) -> isize;
    pub fn ReleaseCapture() -> i32;
    pub fn SetCursor(h_cursor: isize) -> isize;
    pub fn TrackMouseEvent(lp_event_track: *mut TRACKMOUSEEVENT) -> i32;
    pub fn EnableWindow(h_wnd: isize, b_enable: i32) -> i32;
    pub fn DefWindowProcW(h_wnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
    pub fn GetMessageW(
        lp_msg: *mut MSG,
        h_wnd: isize,
        w_msg_filter_min: u32,
        w_msg_filter_max: u32,
    ) -> i32;
    pub fn PeekMessageW(
        lp_msg: *mut MSG,
        h_wnd: isize,
        w_msg_filter_min: u32,
        w_msg_filter_max: u32,
        w_remove_msg: u32,
    ) -> i32;
    pub fn IsDialogMessageW(h_dlg: isize, lp_msg: *mut MSG) -> i32;
    pub fn TranslateMessage(lp_msg: *const MSG) -> i32;
    pub fn DispatchMessageW(lp_msg: *const MSG) -> isize;
    pub fn PostQuitMessage(n_exit_code: i32);
    pub fn PostMessageW(h_wnd: isize, msg: u32, w_param: usize, l_param: isize) -> i32;
    pub fn SendMessageW(h_wnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
    pub fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> isize;
    pub fn SetWindowTextW(h_wnd: isize, lp_string: *const u16) -> i32;
    pub fn GetWindowTextLengthW(h_wnd: isize) -> i32;
    pub fn GetWindowTextW(h_wnd: isize, lp_string: *mut u16, n_max_count: i32) -> i32;
    pub fn SetWindowLongPtrW(h_wnd: isize, n_index: i32, dw_new_long: isize) -> isize;
    pub fn GetWindowLongPtrW(h_wnd: isize, n_index: i32) -> isize;
    pub fn LoadCursorW(h_instance: isize, lp_cursor_name: *const u16) -> isize;
    pub fn CreatePopupMenu() -> isize;
    pub fn DestroyMenu(h_menu: isize) -> i32;
    pub fn AppendMenuW(
        h_menu: isize,
        u_flags: u32,
        u_id_new_item: usize,
        lp_new_item: *const u16,
    ) -> i32;
    pub fn GetCursorPos(lp_point: *mut POINT) -> i32;
    pub fn TrackPopupMenu(
        h_menu: isize,
        u_flags: u32,
        x: i32,
        y: i32,
        n_reserved: i32,
        h_wnd: isize,
        prc_rect: *const RECT,
    ) -> i32;
    pub fn MessageBoxW(
        h_wnd: isize,
        lp_text: *const u16,
        lp_caption: *const u16,
        u_type: u32,
    ) -> i32;
    pub fn GetSystemMetrics(n_index: i32) -> i32;
    pub fn CreateIconIndirect(piconinfo: *const ICONINFO) -> isize;
    pub fn DestroyIcon(h_icon: isize) -> i32;
    pub fn SetTimer(
        h_wnd: isize,
        n_id_event: usize,
        u_elapse: u32,
        lp_timer_func: *const c_void,
    ) -> usize;
    pub fn KillTimer(h_wnd: isize, u_id_event: usize) -> i32;
    pub fn ShutdownBlockReasonCreate(h_wnd: isize, pwsz_reason: *const u16) -> i32;
    pub fn ShutdownBlockReasonDestroy(h_wnd: isize) -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    pub fn CreateFontW(
        c_height: i32,
        c_width: i32,
        c_escapement: i32,
        c_orientation: i32,
        c_weight: i32,
        b_italic: u32,
        b_underline: u32,
        b_strike_out: u32,
        i_char_set: u32,
        i_out_precision: u32,
        i_clip_precision: u32,
        i_quality: u32,
        i_pitch_and_family: u32,
        psz_face_name: *const u16,
    ) -> isize;
    pub fn DeleteObject(ho: isize) -> i32;
    pub fn CreateCompatibleDC(hdc: isize) -> isize;
    pub fn DeleteDC(hdc: isize) -> i32;
    pub fn SelectObject(hdc: isize, h: isize) -> isize;
    pub fn BitBlt(
        hdc: isize,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        hdc_src: isize,
        x1: i32,
        y1: i32,
        rop: u32,
    ) -> i32;
    pub fn CreateSolidBrush(color: u32) -> isize;
    pub fn SetBkMode(hdc: isize, mode: i32) -> i32;
    pub fn SetBkColor(hdc: isize, color: u32) -> u32;
    pub fn SetTextColor(hdc: isize, color: u32) -> u32;
    pub fn SaveDC(hdc: isize) -> i32;
    pub fn RestoreDC(hdc: isize, n_saved_dc: i32) -> i32;
    pub fn IntersectClipRect(
        hdc: isize,
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    ) -> i32;
    pub fn GetGlyphIndicesW(
        hdc: isize,
        lpstr: *const u16,
        c: i32,
        pgi: *mut u16,
        fl: u32,
    ) -> u32;
    pub fn GetSysColorBrush(n_index: i32) -> isize;
    pub fn CreateDIBSection(
        hdc: isize,
        pbmi: *const BITMAPINFOHEADER,
        usage: u32,
        ppv_bits: *mut *mut u8,
        h_section: isize,
        offset: u32,
    ) -> isize;
    pub fn CreateBitmap(
        n_width: i32,
        n_height: i32,
        n_planes: u32,
        n_bit_count: u32,
        lp_bits: *const c_void,
    ) -> isize;
}

#[link(name = "shell32")]
extern "system" {
    pub fn Shell_NotifyIconW(dw_message: u32, lp_data: *const NOTIFYICONDATAW) -> i32;
    pub fn ShellExecuteW(
        hwnd: isize,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> isize;
    pub fn SHBrowseForFolderW(lpbi: *mut BROWSEINFOW) -> *mut c_void;
    pub fn SHGetPathFromIDListW(pidl: *const c_void, psz_path: *mut u16) -> i32;
    pub fn SHChangeNotify(
        w_event_id: i32,
        u_flags: u32,
        dw_item1: *const c_void,
        dw_item2: *const c_void,
    );
    pub fn ExtractIconExW(
        lpsz_file: *const u16,
        n_icon_index: i32,
        phicon_large: *mut isize,
        phicon_small: *mut isize,
        n_icons: u32,
    ) -> u32;
}

#[link(name = "ole32")]
extern "system" {
    pub fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
    pub fn CoTaskMemFree(pv: *mut c_void);
}

#[link(name = "advapi32")]
extern "system" {
    pub fn RegOpenKeyExW(
        h_key: isize,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut isize,
    ) -> i32;
    pub fn RegCreateKeyExW(
        h_key: isize,
        lp_sub_key: *const u16,
        reserved: u32,
        lp_class: *const u16,
        dw_options: u32,
        sam_desired: u32,
        lp_security_attributes: *const c_void,
        phk_result: *mut isize,
        lpdw_disposition: *mut u32,
    ) -> i32;
    pub fn RegQueryValueExW(
        h_key: isize,
        lp_value_name: *const u16,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> i32;
    pub fn RegSetValueExW(
        h_key: isize,
        lp_value_name: *const u16,
        reserved: u32,
        dw_type: u32,
        lp_data: *const u8,
        cb_data: u32,
    ) -> i32;
    pub fn RegDeleteValueW(h_key: isize, lp_value_name: *const u16) -> i32;
    pub fn RegDeleteKeyW(h_key: isize, lp_sub_key: *const u16) -> i32;
    pub fn RegEnumKeyExW(
        h_key: isize,
        dw_index: u32,
        lp_name: *mut u16,
        lpcch_name: *mut u32,
        lp_reserved: *mut u32,
        lp_class: *mut u16,
        lpcch_class: *mut u32,
        lpft_last_write_time: *mut c_void,
    ) -> i32;
    pub fn RegCloseKey(h_key: isize) -> i32;
}

#[link(name = "comctl32")]
extern "system" {
    pub fn InitCommonControlsEx(picce: *const INITCOMMONCONTROLSEX) -> i32;
}

#[link(name = "comdlg32")]
extern "system" {
    pub fn GetOpenFileNameW(arg1: *mut OPENFILENAMEW) -> i32;
    pub fn GetSaveFileNameW(arg1: *mut OPENFILENAMEW) -> i32;
}

#[link(name = "crypt32")]
extern "system" {
    pub fn CryptProtectData(
        p_data_in: *const DATA_BLOB,
        sz_data_descr: *const u16,
        p_optional_entropy: *const DATA_BLOB,
        pv_reserved: *mut c_void,
        p_prompt_struct: *const c_void,
        dw_flags: u32,
        p_data_out: *mut DATA_BLOB,
    ) -> i32;

    pub fn CryptUnprotectData(
        p_data_in: *const DATA_BLOB,
        ppsz_data_descr: *mut *mut u16,
        p_optional_entropy: *const DATA_BLOB,
        pv_reserved: *mut c_void,
        p_prompt_struct: *const c_void,
        dw_flags: u32,
        p_data_out: *mut DATA_BLOB,
    ) -> i32;
}

// ─── Safe Win32 Helpers ──────────────────────────────────────────────────────

/// Encodes a Rust `&str` as a null-terminated UTF-16 `Vec<u16>`.
pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

/// Copies a Rust `&str` into a fixed-size UTF-16 buffer (always null-terminated).
pub fn copy_wide_fixed(src: &str, dst: &mut [u16]) {
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let limit = dst.len() - 1;
    for (slot, unit) in dst.iter_mut().take(limit).zip(src.encode_utf16()) {
        *slot = unit;
    }
}

/// Reads the UTF-8 text of any Win32 control `HWND`.
pub fn get_control_text(hwnd: isize) -> String {
    if hwnd == 0 {
        return String::new();
    }
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len as usize) + 1];
    let actual = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if actual <= 0 {
        return String::new();
    }
    OsString::from_wide(&buf[..actual as usize])
        .to_string_lossy()
        .into_owned()
}

/// Sets the UTF-8 text of any Win32 control `HWND`.
pub fn set_control_text(hwnd: isize, text: &str) {
    if hwnd != 0 {
        let w = to_wide(text);
        unsafe {
            SetWindowTextW(hwnd, w.as_ptr());
        }
    }
}

/// Sets gray placeholder cue text on a single-line ComCtl32 v6 `EDIT` control (`EM_SETCUEBANNER`).
pub fn set_edit_cue_banner(hwnd: isize, cue: &str) {
    if hwnd != 0 {
        let w = to_wide(cue);
        unsafe {
            SendMessageW(hwnd, EM_SETCUEBANNER, 0, w.as_ptr() as isize);
        }
    }
}

/// Enables Per-Monitor DPI v2 awareness and activates Common Controls v6 visual styles
/// so native Win32 widgets render with modern Windows 11 styling and crisp HiDPI text.
pub fn init_modern_visual_styles_and_dpi() {
    unsafe {
        // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
        let _ = SetProcessDpiAwarenessContext(-4isize);
    }

    const MANIFEST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0" processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
</assembly>"#;

    let manifest_path = std::env::temp_dir().join("velomount_comctl_v6.manifest");
    if std::fs::write(&manifest_path, MANIFEST_XML).is_ok() {
        let wide_src: Vec<u16> = manifest_path
            .as_os_str()
            .encode_wide()
            .chain(core::iter::once(0))
            .collect();
        let act_ctx = ACTCTXW {
            cb_size: size_of::<ACTCTXW>() as u32,
            dw_flags: 0,
            lp_source: wide_src.as_ptr(),
            w_processor_architecture: 0,
            w_lang_id: 0,
            lp_assembly_directory: core::ptr::null(),
            lp_resource_name: core::ptr::null(),
            lp_application_name: core::ptr::null(),
            h_module: 0,
        };
        unsafe {
            let handle = CreateActCtxW(&act_ctx);
            if handle != -1isize && handle != 0 {
                let mut cookie: usize = 0;
                let _ = ActivateActCtx(handle, &mut cookie);
            }
        }
    }

    let icc = INITCOMMONCONTROLSEX {
        dw_size: size_of::<INITCOMMONCONTROLSEX>() as u32,
        dw_icc: 0x0000_40FF, // ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES (ListView + Tooltips)
    };
    unsafe {
        let _ = InitCommonControlsEx(&icc);
    }
}

/// Creates a native Win32 ComCtl32 multi-line hover tooltip window (`tooltips_class32`).
pub fn create_tooltip_window(owner_hwnd: isize, font: isize, max_width_px: i32) -> isize {
    let h_inst = unsafe { GetModuleHandleW(core::ptr::null()) };
    let cls_w = to_wide("tooltips_class32");
    let tip = unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST,
            cls_w.as_ptr(),
            core::ptr::null(),
            WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX,
            0,
            0,
            0,
            0,
            owner_hwnd,
            0,
            h_inst,
            core::ptr::null_mut(),
        )
    };
    if tip == 0 {
        return 0;
    }
    unsafe {
        SetWindowPos(
            tip,
            HWND_TOPMOST,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        );
        if font != 0 {
            SendMessageW(tip, WM_SETFONT, font as usize, 1);
        }
        if max_width_px > 0 {
            SendMessageW(tip, TTM_SETMAXTIPWIDTH, 0, max_width_px as isize);
        }
        // Responsive 220ms hover delay and 15s auto-pop so multi-line tips can be read comfortably.
        SendMessageW(tip, TTM_SETDELAYTIME, TTDT_INITIAL, 220);
        SendMessageW(tip, TTM_SETDELAYTIME, TTDT_AUTOPOP, 15_000);
    }
    tip
}

/// Attaches a hover tooltip (`TTF_IDISHWND | TTF_SUBCLASS`) to `control_hwnd`.
pub fn register_tooltip_tool(
    tooltip_hwnd: isize,
    owner_hwnd: isize,
    control_hwnd: isize,
    text: &str,
) -> bool {
    if tooltip_hwnd == 0 || control_hwnd == 0 {
        return false;
    }
    let mut wide = to_wide(text);
    let mut ti: TTTOOLINFOW = unsafe { zeroed() };
    ti.cb_size = TTTOOLINFOW_V1_SIZE;
    ti.u_flags = TTF_IDISHWND | TTF_SUBCLASS;
    ti.hwnd = owner_hwnd;
    ti.u_id = control_hwnd as usize;
    ti.lpsz_text = wide.as_mut_ptr();
    let ok =
        unsafe { SendMessageW(tooltip_hwnd, TTM_ADDTOOLW, 0, &ti as *const TTTOOLINFOW as isize) };
    ok != 0
}

/// Updates the hover tooltip text previously registered on `control_hwnd`.
pub fn update_tooltip_tool(
    tooltip_hwnd: isize,
    owner_hwnd: isize,
    control_hwnd: isize,
    text: &str,
) {
    if tooltip_hwnd == 0 || control_hwnd == 0 {
        return;
    }
    let mut wide = to_wide(text);
    let mut ti: TTTOOLINFOW = unsafe { zeroed() };
    ti.cb_size = TTTOOLINFOW_V1_SIZE;
    ti.u_flags = TTF_IDISHWND | TTF_SUBCLASS;
    ti.hwnd = owner_hwnd;
    ti.u_id = control_hwnd as usize;
    ti.lpsz_text = wide.as_mut_ptr();
    unsafe {
        SendMessageW(
            tooltip_hwnd,
            TTM_UPDATETIPTEXTW,
            0,
            &ti as *const TTTOOLINFOW as isize,
        );
    }
}

/// Sets or clears the bold header title and icon (`TTI_INFO` / `TTI_NONE`) on a tooltip window.
pub fn set_tooltip_title(tooltip_hwnd: isize, icon: usize, title: &str) {
    if tooltip_hwnd == 0 {
        return;
    }
    let actual_icon = if title.is_empty() { TTI_NONE } else { icon };
    let wide = to_wide(title);
    unsafe {
        SendMessageW(tooltip_hwnd, TTM_SETTITLEW, actual_icon, wide.as_ptr() as isize);
    }
}

/// Scales a logical 96-DPI pixel coordinate by the window/system DPI.
#[inline]
pub fn scale_dpi(px: i32, dpi: u32) -> i32 {
    ((px as i64 * dpi as i64 + 48) / 96) as i32
}

/// Converts physical pixels at `dpi` back into 96-DPI logical pixels with symmetric rounding
/// so `unscale_dpi(scale_dpi(v, dpi), dpi) == v` for all `dpi >= 96` (no 1px drift).
pub fn unscale_dpi(px: i32, dpi: u32) -> i32 {
    let d = dpi.max(96) as i64;
    if px >= 0 {
        ((px as i64 * 96 + d / 2) / d) as i32
    } else {
        ((px as i64 * 96 - d / 2) / d) as i32
    }
}

/// Creates a crisp ClearType UI font matching the active locale (`Segoe UI` / `Malgun Gothic` /
/// `Microsoft YaHei UI`) scaled to `dpi`.
pub fn create_ui_font(point_size: i32, bold: bool, dpi: u32) -> isize {
    let height = -((point_size as i64 * dpi as i64 + 36) / 72) as i32;
    let weight = if bold { 600 } else { 400 };
    let face = to_wide(crate::fluent_ui::active_ui_font_family());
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

fn sd_rounded_box(px: f32, py: f32, cx: f32, cy: f32, bx: f32, by: f32, r: f32) -> f32 {
    let qx = (px - cx).abs() - (bx - r);
    let qy = (py - cy).abs() - (by - r);
    let out_x = qx.max(0.0);
    let out_y = qy.max(0.0);
    (out_x * out_x + out_y * out_y).sqrt() + qx.max(qy).min(0.0) - r
}

fn sd_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let pax = px - ax;
    let pay = py - ay;
    let bax = bx - ax;
    let bay = by - ay;
    let denom = bax * bax + bay * bay;
    let h = if denom > 0.0 {
        ((pax * bax + pay * bay) / denom).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let dx = pax - bax * h;
    let dy = pay - bay * h;
    (dx * dx + dy * dy).sqrt()
}

/// Renders a clean 32x32 SDF anti-aliased 32-bit ARGB icon in memory (`active = false` -> Cobalt
/// Blue, `active = true` -> Emerald Green with active mount indicator).
pub fn create_brand_icon(active: bool) -> isize {
    let width = 32i32;
    let height = 32i32;
    let bmi = BITMAPINFOHEADER {
        bi_size: size_of::<BITMAPINFOHEADER>() as u32,
        bi_width: width,
        bi_height: -height, // Top-down DIB
        bi_planes: 1,
        bi_bit_count: 32,
        bi_compression: 0, // BI_RGB
        bi_size_image: (width * height * 4) as u32,
        bi_x_pels_per_meter: 0,
        bi_y_pels_per_meter: 0,
        bi_clr_used: 0,
        bi_clr_important: 0,
    };

    let mut bits_ptr: *mut u8 = core::ptr::null_mut();
    let hbm_color = unsafe { CreateDIBSection(0, &bmi, 0, &mut bits_ptr, 0, 0) };
    if hbm_color == 0 || bits_ptr.is_null() {
        return 0;
    }

    // Top-to-bottom subtle Fluent gradient matching build.rs's embedded multi-size .ico
    let (top_rgb, bot_rgb) = if active {
        ((24.0f32, 198.0f32, 134.0f32), (12.0f32, 154.0f32, 102.0f32))
    } else {
        ((38.0f32, 120.0f32, 255.0f32), (20.0f32, 84.0f32, 214.0f32))
    };

    let pixels =
        unsafe { core::slice::from_raw_parts_mut(bits_ptr as *mut u32, (width * height) as usize) };
    let mut mask_bytes = [0u8; 128]; // 32x32 1-bpp AND mask (4 bytes/row)
    for y in 0..height {
        let fy = y as f32 + 0.5;
        let grad_t = ((fy - 2.0) / 28.0).clamp(0.0, 1.0);
        let bg_r = top_rgb.0 + (bot_rgb.0 - top_rgb.0) * grad_t;
        let bg_g = top_rgb.1 + (bot_rgb.1 - top_rgb.1) * grad_t;
        let bg_b = top_rgb.2 + (bot_rgb.2 - top_rgb.2) * grad_t;

        for x in 0..width {
            let fx = x as f32 + 0.5;
            let idx = (y * width + x) as usize;
            let d_badge = sd_rounded_box(fx, fy, 16.0, 16.0, 14.0, 14.0, 6.4);
            let badge_cov = (0.5 - d_badge).clamp(0.0, 1.0);
            if badge_cov <= 0.0 {
                pixels[idx] = 0x0000_0000;
                mask_bytes[(y as usize) * 4 + (x as usize) / 8] |= 0x80 >> (x % 8);
                continue;
            }

            let d_left = sd_segment(fx, fy, 9.2, 7.8, 16.0, 19.0) - 1.62;
            let d_right = sd_segment(fx, fy, 16.0, 19.0, 22.8, 7.8) - 1.62;
            let d_bar = sd_segment(fx, fy, 8.8, 24.2, 23.2, 24.2) - 1.38;
            let d_glyph = d_left.min(d_right).min(d_bar);
            let glyph_cov = (0.5 - d_glyph).clamp(0.0, 1.0);

            let r = (bg_r * (1.0 - glyph_cov) + 255.0 * glyph_cov)
                .round()
                .clamp(0.0, 255.0) as u32;
            let g = (bg_g * (1.0 - glyph_cov) + 255.0 * glyph_cov)
                .round()
                .clamp(0.0, 255.0) as u32;
            let b = (bg_b * (1.0 - glyph_cov) + 255.0 * glyph_cov)
                .round()
                .clamp(0.0, 255.0) as u32;
            let a = (badge_cov * 255.0).round().clamp(0.0, 255.0) as u32;

            pixels[idx] = (a << 24) | (r << 16) | (g << 8) | b;
            if a < 128 {
                mask_bytes[(y as usize) * 4 + (x as usize) / 8] |= 0x80 >> (x % 8);
            }
        }
    }

    let hbm_mask = unsafe { CreateBitmap(width, height, 1, 1, mask_bytes.as_ptr() as *const c_void) };
    let ii = ICONINFO {
        f_icon: 1,
        x_hotspot: 0,
        y_hotspot: 0,
        hbm_mask,
        hbm_color,
    };
    let hicon = unsafe { CreateIconIndirect(&ii) };
    unsafe {
        if hbm_mask != 0 {
            DeleteObject(hbm_mask);
        }
        DeleteObject(hbm_color);
    }
    hicon
}

/// Returns the current process working set memory in MiB (e.g. `4.2`).
pub fn current_working_set_mib() -> f64 {
    let mut pmc: PROCESS_MEMORY_COUNTERS = unsafe { zeroed() };
    pmc.cb = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) };
    if ok != 0 {
        (pmc.working_set_size as f64) / (1024.0 * 1024.0)
    } else {
        0.0
    }
}

/// Trims unused working set pages after destroying an on-demand GUI window.
pub fn trim_working_set() {
    unsafe {
        let _ = SetProcessWorkingSetSize(GetCurrentProcess(), -1, -1);
    }
}

/// Opens a native Win32 file picker dialog (`GetOpenFileNameW`).
pub fn pick_open_file(owner_hwnd: isize, title: &str) -> Option<PathBuf> {
    let filter: Vec<u16> = "All Files (*.*)\0*.*\0\0".encode_utf16().collect();
    let title_w = to_wide(title);
    let mut file_buf = vec![0u16; 1024];

    let mut ofn: OPENFILENAMEW = unsafe { zeroed() };
    ofn.l_struct_size = size_of::<OPENFILENAMEW>() as u32;
    ofn.hwnd_owner = owner_hwnd;
    ofn.lpstr_filter = filter.as_ptr();
    ofn.lpstr_file = file_buf.as_mut_ptr();
    ofn.n_max_file = file_buf.len() as u32;
    ofn.lpstr_title = title_w.as_ptr();
    ofn.flags = 0x0000_0800 | 0x0000_1000 | 0x0000_0008; // OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok != 0 {
        let end = file_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(file_buf.len());
        if end > 0 {
            return Some(PathBuf::from(OsString::from_wide(&file_buf[..end])));
        }
    }
    None
}

/// Opens a native Win32 JSON file picker dialog (`GetOpenFileNameW`).
pub fn pick_open_json_file(owner_hwnd: isize, title: &str) -> Option<PathBuf> {
    let filter: Vec<u16> = "JSON Files (*.json)\0*.json\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title_w = to_wide(title);
    let mut file_buf = vec![0u16; 1024];

    let mut ofn: OPENFILENAMEW = unsafe { zeroed() };
    ofn.l_struct_size = size_of::<OPENFILENAMEW>() as u32;
    ofn.hwnd_owner = owner_hwnd;
    ofn.lpstr_filter = filter.as_ptr();
    ofn.lpstr_file = file_buf.as_mut_ptr();
    ofn.n_max_file = file_buf.len() as u32;
    ofn.lpstr_title = title_w.as_ptr();
    ofn.flags = 0x0000_0800 | 0x0000_1000 | 0x0000_0008; // OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR

    if unsafe { GetOpenFileNameW(&mut ofn) } != 0 {
        let end = file_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(file_buf.len());
        if end > 0 {
            return Some(PathBuf::from(OsString::from_wide(&file_buf[..end])));
        }
    }
    None
}

/// Opens a native Win32 Save File dialog for JSON export (`GetSaveFileNameW`).
pub fn pick_save_json_file(
    owner_hwnd: isize,
    title: &str,
    default_name: &str,
) -> Option<PathBuf> {
    let filter: Vec<u16> = "JSON Files (*.json)\0*.json\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let def_ext = to_wide("json");
    let title_w = to_wide(title);
    let mut file_buf = vec![0u16; 1024];
    let init_w = to_wide(default_name);
    let copy_len = init_w.len().min(file_buf.len());
    file_buf[..copy_len].copy_from_slice(&init_w[..copy_len]);

    let mut ofn: OPENFILENAMEW = unsafe { zeroed() };
    ofn.l_struct_size = size_of::<OPENFILENAMEW>() as u32;
    ofn.hwnd_owner = owner_hwnd;
    ofn.lpstr_filter = filter.as_ptr();
    ofn.lpstr_file = file_buf.as_mut_ptr();
    ofn.n_max_file = file_buf.len() as u32;
    ofn.lpstr_title = title_w.as_ptr();
    ofn.lpstr_def_ext = def_ext.as_ptr();
    ofn.flags = 0x0000_0002 | 0x0000_0800 | 0x0000_0008; // OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR

    if unsafe { GetSaveFileNameW(&mut ofn) } != 0 {
        let end = file_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(file_buf.len());
        if end > 0 {
            return Some(PathBuf::from(OsString::from_wide(&file_buf[..end])));
        }
    }
    None
}

/// Opens a native Win32 folder picker dialog (`SHBrowseForFolderW`).
pub fn pick_folder(owner_hwnd: isize, title: &str) -> Option<PathBuf> {
    unsafe {
        // COINIT_APARTMENTTHREADED = 0x2 (required for BIF_NEWDIALOGSTYLE)
        let _ = CoInitializeEx(core::ptr::null_mut(), 0x2);
    }
    let title_w = to_wide(title);
    let mut display_buf = [0u16; 260];
    let mut bi: BROWSEINFOW = unsafe { zeroed() };
    bi.hwnd_owner = owner_hwnd;
    bi.psz_display_name = display_buf.as_mut_ptr();
    bi.lpsz_title = title_w.as_ptr();
    bi.ul_flags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;

    let pidl = unsafe { SHBrowseForFolderW(&mut bi) };
    if pidl.is_null() {
        return None;
    }

    let mut path_buf = vec![0u16; 1024];
    let ok = unsafe { SHGetPathFromIDListW(pidl, path_buf.as_mut_ptr()) };
    unsafe {
        CoTaskMemFree(pidl);
    }
    if ok != 0 {
        let end = path_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(path_buf.len());
        if end > 0 {
            return Some(PathBuf::from(OsString::from_wide(&path_buf[..end])));
        }
    }
    None
}

/// Displays a Windows system tray balloon / toast notification via `Shell_NotifyIconW(NIF_INFO)`.
pub fn show_tray_balloon(hwnd: isize, icon_id: u32, title: &str, body: &str, info_flags: u32) {
    if hwnd == 0 {
        return;
    }
    let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
    nid.cb_size = size_of::<NOTIFYICONDATAW>() as u32;
    nid.h_wnd = hwnd;
    nid.u_id = icon_id;
    nid.u_flags = NIF_INFO;
    nid.dw_info_flags = info_flags;
    copy_wide_fixed(title, &mut nid.sz_info_title);
    copy_wide_fixed(body, &mut nid.sz_info);
    unsafe {
        let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
    }
}

const RUN_REG_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_VALUE_NAME: &str = "VeloMount";

/// Checks whether VeloMount is registered under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
pub fn is_windows_startup_enabled() -> bool {
    let subkey_w = to_wide(RUN_REG_SUBKEY);
    let val_w = to_wide(RUN_VALUE_NAME);
    let mut hkey: isize = 0;
    let st = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if st != 0 || hkey == 0 {
        return false;
    }
    let mut reg_type: u32 = 0;
    let mut cb: u32 = 0;
    let q = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            core::ptr::null_mut(),
            &mut reg_type,
            core::ptr::null_mut(),
            &mut cb,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    q == 0 && reg_type == REG_SZ && cb > 2
}

/// Enables or disables automatic startup on Windows logon for the current user (`HKCU\...\Run`).
pub fn set_windows_startup_enabled(enable: bool) -> Result<(), String> {
    let subkey_w = to_wide(RUN_REG_SUBKEY);
    let val_w = to_wide(RUN_VALUE_NAME);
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
        return Err(crate::i18n::tf(
            "err.startup_reg_open",
            &[("code", &st.to_string())],
        ));
    }

    let res = if enable {
        let exe = std::env::current_exe()
            .map_err(|e| crate::i18n::tf("err.startup_exe_path", &[("error", &e.to_string())]))?;
        let cmd = format!("\"{}\" --minimized", exe.display());
        let cmd_w = to_wide(&cmd);
        let byte_len = (cmd_w.len() * size_of::<u16>()) as u32;
        let w = unsafe {
            RegSetValueExW(
                hkey,
                val_w.as_ptr(),
                0,
                REG_SZ,
                cmd_w.as_ptr() as *const u8,
                byte_len,
            )
        };
        if w == 0 {
            Ok(())
        } else {
            Err(crate::i18n::tf(
                "err.startup_reg_set",
                &[("code", &w.to_string())],
            ))
        }
    } else {
        let d = unsafe { RegDeleteValueW(hkey, val_w.as_ptr()) };
        // ERROR_FILE_NOT_FOUND (2) means already removed
        if d == 0 || d == 2 {
            Ok(())
        } else {
            Err(crate::i18n::tf(
                "err.startup_reg_del",
                &[("code", &d.to_string())],
            ))
        }
    };

    unsafe {
        RegCloseKey(hkey);
    }
    res
}

/// Upgrades an older `HKCU\...\Run\VeloMount` entry pointing to the current executable
/// (without `--minimized`) so Windows logon auto-start stays quietly in the tray while
/// manual double-click launches open the Dashboard window directly.
pub fn ensure_startup_minimized_flag() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let subkey_w = to_wide(RUN_REG_SUBKEY);
    let val_w = to_wide(RUN_VALUE_NAME);
    let mut hkey: isize = 0;
    let st = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if st != 0 || hkey == 0 {
        return;
    }
    let mut reg_type: u32 = 0;
    let mut buf = vec![0u16; 1024];
    let mut cb = (buf.len() * size_of::<u16>()) as u32;
    let q = unsafe {
        RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            core::ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr() as *mut u8,
            &mut cb,
        )
    };
    unsafe {
        RegCloseKey(hkey);
    }
    if q != 0 || reg_type != REG_SZ || cb < 2 {
        return;
    }
    let wlen = (cb as usize) / size_of::<u16>();
    let end = buf[..wlen.min(buf.len())]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(wlen.min(buf.len()));
    let existing = String::from_utf16_lossy(&buf[..end]);
    let old_exact = format!("\"{}\"", exe.display());
    if existing.trim().eq_ignore_ascii_case(&old_exact) {
        let _ = set_windows_startup_enabled(true);
    }
}

/// Opens a path or URL in Windows Explorer / default browser (`ShellExecuteW`).
pub fn shell_open(target: &str) {
    let op = to_wide("open");
    let file = to_wide(target);
    unsafe {
        let _ = ShellExecuteW(
            0,
            op.as_ptr(),
            file.as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            SW_SHOW,
        );
    }
}

/// Official WinFsp release download page.
pub const WINFSP_DOWNLOAD_URL: &str = "https://winfsp.dev/rel/";
/// Official WinGet one-liner to install WinFsp from a Windows terminal.
pub const WINFSP_WINGET_CMD: &str = "winget install -e --id WinFsp.WinFsp";

/// Returns `true` when the WinFsp runtime is not installed (`RegistryNotFound` or `DllNotFound`).
pub fn is_winfsp_missing() -> bool {
    matches!(
        velomount_core::winfsp_dl::winfsp_api(),
        Err(ref err) if err.is_not_installed()
    )
}

/// Returns the localized installation guidance shown when WinFsp is missing.
pub fn winfsp_install_guide_text() -> &'static str {
    crate::i18n::t("winfsp.guide_body")
}

/// Prompts a localized installation dialog when WinFsp is missing and opens the
/// official download page if the user clicks Yes.
pub fn prompt_winfsp_install_guide(owner_hwnd: isize) {
    let body_w = to_wide(winfsp_install_guide_text());
    let title_w = to_wide(crate::i18n::t("winfsp.guide_title"));
    let ans = unsafe {
        MessageBoxW(
            owner_hwnd,
            body_w.as_ptr(),
            title_w.as_ptr(),
            MB_YESNO | MB_ICONINFORMATION,
        )
    };
    if ans == IDYES {
        shell_open(WINFSP_DOWNLOAD_URL);
    }
}

/// Returns free Windows drive letters (`D:` .. `Z:`) plus `"*"` (Auto).
pub fn available_drive_letters(include_drive: Option<&str>) -> Vec<String> {
    let bitmask = unsafe { GetLogicalDrives() };
    let mut list = vec![String::from("*")];
    for idx in 3u8..26u8 {
        let letter = (b'A' + idx) as char;
        let drive = format!("{letter}:");
        let in_use = (bitmask & (1u32 << idx)) != 0;
        if !in_use || include_drive.is_some_and(|inc| inc.eq_ignore_ascii_case(&drive)) {
            list.push(drive);
        }
    }
    list
}

/// Returns the current local wall-clock time as `("HH:MM:SS", "YYYY-MM-DD HH:MM:SS")`.
pub fn current_local_timestamps() -> (String, String) {
    let mut st = SYSTEMTIME::default();
    unsafe {
        GetLocalTime(&mut st);
    }
    let hms = format!("{:02}:{:02}:{:02}", st.w_hour, st.w_minute, st.w_second);
    let full = format!(
        "{:04}-{:02}-{:02} {hms}",
        st.w_year, st.w_month, st.w_day
    );
    (hms, full)
}

/// Copies UTF-8 `text` onto the Windows Clipboard as `CF_UNICODETEXT` (`\r\n` normalized).
pub fn copy_text_to_clipboard(owner_hwnd: isize, text: &str) -> bool {
    const GMEM_MOVEABLE: u32 = 0x0002;
    const CF_UNICODETEXT: u32 = 13;

    let crlf_normalized = text.replace("\r\n", "\n").replace('\n', "\r\n");
    let wide = to_wide(&crlf_normalized);
    let byte_len = wide.len() * size_of::<u16>();

    unsafe {
        if OpenClipboard(owner_hwnd) == 0 {
            return false;
        }
        let _ = EmptyClipboard();
        let h_mem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
        if h_mem == 0 {
            let _ = CloseClipboard();
            return false;
        }
        let dst = GlobalLock(h_mem) as *mut u16;
        if dst.is_null() {
            let _ = GlobalFree(h_mem);
            let _ = CloseClipboard();
            return false;
        }
        core::ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
        let _ = GlobalUnlock(h_mem);

        let ok = SetClipboardData(CF_UNICODETEXT, h_mem) != 0;
        if !ok {
            let _ = GlobalFree(h_mem);
        }
        let _ = CloseClipboard();
        ok
    }
}

/// Registers or clears a Windows shutdown block reason on `hwnd` (`ShutdownBlockReasonCreate` /
/// `ShutdownBlockReasonDestroy`) so Windows displays a clear upload-in-progress warning rather
/// than terminating VeloMount while staged uploads are still flushing.
pub fn set_shutdown_block_reason(hwnd: isize, reason: Option<&str>) {
    if hwnd == 0 {
        return;
    }
    match reason {
        Some(text) => {
            let w = to_wide(text);
            unsafe {
                let _ = ShutdownBlockReasonCreate(hwnd, w.as_ptr());
            }
        }
        None => unsafe {
            let _ = ShutdownBlockReasonDestroy(hwnd);
        },
    }
}

/// Wraps a `WndProc` body with `std::panic::catch_unwind` so Rust panics never unwind across `user32.dll`.
#[inline]
pub fn catch_wndproc<F: FnOnce() -> isize>(label: &'static str, f: F) -> isize {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(_) => {
            eprintln!("[velomount-app] caught panic in `{label}` WndProc");
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_tooltip_registers_and_updates_child_tools() {
        init_modern_visual_styles_and_dpi();
        let h_inst = unsafe { GetModuleHandleW(core::ptr::null()) };
        let static_cls = to_wide("STATIC");
        let btn_cls = to_wide("BUTTON");
        let host = unsafe {
            CreateWindowExW(
                0,
                static_cls.as_ptr(),
                core::ptr::null(),
                WS_POPUP,
                0,
                0,
                200,
                80,
                0,
                0,
                h_inst,
                core::ptr::null_mut(),
            )
        };
        assert_ne!(host, 0);
        let q_w = to_wide("?");
        let btn = unsafe {
            CreateWindowExW(
                0,
                btn_cls.as_ptr(),
                q_w.as_ptr(),
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                0,
                0,
                22,
                22,
                host,
                100,
                h_inst,
                core::ptr::null_mut(),
            )
        };
        assert_ne!(btn, 0);

        let tip = create_tooltip_window(host, 0, 360);
        assert_ne!(tip, 0, "tooltips_class32 creation must succeed");
        assert!(
            register_tooltip_tool(tip, host, btn, "초기 툴팁"),
            "TTM_ADDTOOLW must accept TTTOOLINFOW"
        );
        set_tooltip_title(tip, TTI_INFO, "저사양 서버 모드 안내");
        update_tooltip_tool(tip, host, btn, "업데이트된 다중 줄\r\n툴팁 설명");

        unsafe {
            DestroyWindow(tip);
            DestroyWindow(host);
        }
    }

    #[test]
    fn winfsp_install_guide_contains_download_url_and_winget_command() {
        let msg = winfsp_install_guide_text();
        assert!(msg.contains(WINFSP_DOWNLOAD_URL));
        assert!(msg.contains(WINFSP_WINGET_CMD));
    }
}
