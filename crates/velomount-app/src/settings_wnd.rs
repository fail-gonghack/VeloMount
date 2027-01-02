// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Windows 11 Native Fluent 2-View Settings & Drive Dashboard Window (`SettingsWindow`).
//!
//! Architecture:
//! - **View 1 (`ViewMode::Dashboard`)**: Clean, ad-free Drive List Dashboard opened from the tray.
//!   Displays each saved remote drive as a crisp Windows 11 `SettingsCard` with a `Segoe Fluent Icons`
//!   protocol tile, framed `[Z:]` drive badge, connection target summary, and 1-click actions
//!   (`▶ 연결` / `■ 끊기`, `📁 폴더 열기`, `⚙ 설정 편집`, `🗑 삭제`).
//! - **View 2 (`ViewMode::EditProfile`)**: Dedicated full-width Windows 11 `설정(Win + I)` editor
//!   entered via `+ 드라이브 추가` or `⚙`. Every row aligns strictly along a single two-column grid
//!   (`x = 40` label column, `x = 200..740` input column) with zero truncated text, native
//!   ComCtl32 cue placeholders (`EM_SETCUEBANNER`), WinUI 3 `4px` `TextBox` wrappers (100% native
//!   Korean Hangul IME), sliding `ToggleSwitch`es, and a collapsible `고급 옵션` expander.
//! - **Zero Resident Bloat**: Completely destroyed (`DestroyWindow` + GDI RAII drop + working-set
//!   trim) when closed so background tray residency stays ~2.8 MiB.

use core::mem::{size_of, zeroed};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use velomount_core::{
    discover_lan_storage_services, parse_google_client_secret_json, run_pkce_browser_login,
    ActiveUploadProgress, DiscoveredLanService, MdnsStorageProtocol, OAuthPkceRequest,
    OAuthProvider, OAuthTokenResult, VolumeSpaceReport,
};

use crate::about_wnd::{
    show_about_window, velomount_file_lock_guide_url, VELOMOUNT_FEEDBACK_URL,
};
use crate::activity_log::show_activity_log_window;
use crate::disk_cache_wnd::show_disk_cache_window;
use crate::config::{
    clamp_auto_mount_delay_secs, default_known_hosts_path, sanitize_settings_window_height,
    DriveMountMode, DriveProfile, FtpSecurityKind, HostKeyMode, NotificationMode,
    ProfileBackendKind, SftpAuthKind, TlsTrustKind, DEFAULT_SETTINGS_WINDOW_HEIGHT_LOGICAL,
    MAX_AUTO_MOUNT_DELAY_SECS,
};
use crate::drive_icon::{icon_index_for_backend_kind, icon_index_for_profile};
use crate::fluent_ui::{
    apply_win11_window_theme, backend_visual_spec, compute_scrollbar_thumb_rect,
    enable_win11_custom_titlebar, measure_singleline_text_px, pt_in_rect, rect, rect_dpi,
    ButtonStyle, Color, FluentBrushes, FluentCanvas, FluentFonts, FluentPalette,
    FluentTooltipPopup, ICON_ADD, ICON_BACK, ICON_CLOSE, ICON_CLOUD, ICON_COPY, ICON_DELETE,
    ICON_FEEDBACK, ICON_FOLDER_OPEN, ICON_GLOBE, ICON_HARD_DRIVE, ICON_INFO, ICON_LOCK, ICON_PLAY,
    ICON_SETTINGS, ICON_STOP, ICON_SYNC,
};
use crate::i18n::{current_preference, current_selector_label, language_menu_options, t, tf};
use crate::manager::{
    clean_user_path, extract_tls_host_port, file_looks_like_private_key, format_human_bytes,
    format_human_rate, format_volume_space_tooltip, has_saved_tls_trust,
    is_promptable_tls_rejection, prompt_manage_profile_locks_modal,
    prompt_show_profile_volumes_modal, prompt_tls_certificate_trust, reset_saved_tls_trust,
    show_tls_downgrade_blocked_alert, show_tls_expired_alert, test_profile_connection_detailed,
    ActivityLevel, ConnectFailure, ConnectionTestReport, MountManager, MountState,
    BOOT_RETRY_BACKOFF_SECS,
};
use crate::popup_menu::{show_fluent_popup_menu, PopupMenuConfig, PopupMenuEntry};
use crate::remote_browser::{
    parse_smart_address_for_backend, prompt_remote_folder_modal, suggest_profile_display_name,
};
use crate::win32_ui::{
    available_drive_letters, catch_wndproc, get_control_text, is_windows_startup_enabled,
    is_winfsp_missing, pick_folder, pick_open_file, pick_open_json_file, pick_save_json_file,
    prompt_winfsp_install_guide, scale_dpi, set_control_text, set_edit_cue_banner,
    set_windows_startup_enabled, shell_open, to_wide, trim_working_set, unscale_dpi,
    AdjustWindowRectEx, BeginPaint, ClientToScreen, CreateWindowExW, DefWindowProcW, DestroyWindow,
    DispatchMessageW, EnableWindow, EndPaint, GetClientRect, GetDpiForSystem, GetDpiForWindow,
    GetFocus, GetKeyState, GetMessageW, GetModuleHandleW, GetMonitorInfoW, GetSystemMetrics,
    GetWindowLongPtrW, InvalidateRect, IsChild, IsIconic, IsWindow, IsZoomed, KillTimer,
    LoadCursorW, MessageBoxW, MonitorFromWindow, PostMessageW, PostQuitMessage, RegisterClassExW,
    ReleaseCapture, ScreenToClient, SendMessageW, SetBkColor, SetCapture, SetCursor, SetFocus,
    SetForegroundWindow, SetTextColor, SetTimer, SetWindowLongPtrW, SetWindowPos, ShowWindow,
    TrackMouseEvent, TranslateMessage, UpdateWindow, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_RIGHT,
    DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, EN_KILLFOCUS, EN_SETFOCUS, ES_AUTOHSCROLL,
    ES_AUTOVSCROLL, ES_MULTILINE, ES_PASSWORD, ES_WANTRETURN, GWLP_USERDATA, HTBOTTOM,
    HTBOTTOMLEFT, HTBOTTOMRIGHT, HTCAPTION, HTCLIENT, HTLEFT, HTRIGHT, HTSYSMENU, HTTOP, HTTOPLEFT,
    HTTOPRIGHT, IDC_ARROW, IDC_HAND, IDYES, MB_DEFBUTTON2, MB_ICONINFORMATION, MB_ICONWARNING,
    MB_OK, MB_YESNO, MINMAXINFO, MONITORINFO, MONITOR_DEFAULTTOPRIMARY, MSG, NCCALCSIZE_PARAMS,
    PAINTSTRUCT, POINT, RECT, SIZE_RESTORED, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE,
    SWP_NOSIZE, SWP_NOZORDER, SW_HIDE, SW_MINIMIZE, SW_RESTORE, SW_SHOW, TME_LEAVE,
    TRACKMOUSEEVENT, VK_CONTROL, VK_DELETE, VK_DOWN, VK_END, VK_F5, VK_HOME, VK_MENU, VK_N,
    VK_NEXT, VK_PRIOR, VK_RETURN, VK_SPACE, VK_UP, WM_ACTIVATE, WM_APP_MDNS_DONE,
    WM_APP_OAUTH_DONE, WM_APP_TEST_CONN_DONE, WM_CAPTURECHANGED, WM_CLOSE, WM_COMMAND,
    WM_CONTEXTMENU, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_ERASEBKGND, WM_EXITSIZEMOVE,
    WM_GETMINMAXINFO, WM_KEYDOWN, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSELEAVE,
    WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NCACTIVATE, WM_NCCALCSIZE, WM_NCDESTROY, WM_NCHITTEST,
    WM_NCMOUSEMOVE, WM_PAINT, WM_RBUTTONUP, WM_SETCURSOR, WM_SETFONT, WM_SETTINGCHANGE, WM_SIZE,
    WM_SYSKEYDOWN, WM_TIMER, WNDCLASSEXW, WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN, WS_EX_APPWINDOW,
    WS_EX_CONTROLPARENT, WS_EX_DLGMODALFRAME, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU,
    WS_TABSTOP, WS_THICKFRAME, WS_VISIBLE, WS_VSCROLL,
};

const SETTINGS_CLASS_NAME: &str = "VeloMountSettingsWnd";
const TIMER_STATUS_REFRESH: usize = 1;
const TIMER_TOOLTIP_DELAY: usize = 2;
const TIMER_BUSY_SPINNER: usize = 3;
const EM_SETPASSWORDCHAR: u32 = 0x00CC;
const EM_SETREADONLY: u32 = 0x00CF;
const EM_GETPASSWORDCHAR: u32 = 0x00D2;
const CS_DBLCLKS: u32 = 0x0008;
const HTBORDER: isize = 18;

const SETTINGS_WIN_STYLE: u32 =
    WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_THICKFRAME | WS_CLIPCHILDREN;
const SETTINGS_EX_STYLE: u32 = WS_EX_APPWINDOW | WS_EX_CONTROLPARENT;

#[inline]
const fn offset_rect_y(rc: RECT, dy: i32) -> RECT {
    RECT {
        left: rc.left,
        top: rc.top + dy,
        right: rc.right,
        bottom: rc.bottom + dy,
    }
}

fn outer_size_for_client(dpi: u32, client_w_logical: i32, client_h_logical: i32) -> (i32, i32) {
    let mut frame = rect(
        0,
        0,
        scale_dpi(client_w_logical, dpi),
        scale_dpi(client_h_logical, dpi),
    );
    unsafe {
        AdjustWindowRectEx(&mut frame, SETTINGS_WIN_STYLE, 0, SETTINGS_EX_STYLE);
    }
    // `WM_NCCALCSIZE` removes the top non-client caption (`rgrc[0].top = orig_top`),
    // so only the bottom frame thickness (`frame.bottom - client_h`) adds to outer height.
    (frame.right - frame.left, frame.bottom)
}

fn primary_monitor_work_area() -> RECT {
    let hmon = unsafe { MonitorFromWindow(0, MONITOR_DEFAULTTOPRIMARY) };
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
    RECT {
        left: 0,
        top: 0,
        right: unsafe { GetSystemMetrics(0) }.max(CLIENT_W),
        bottom: unsafe { GetSystemMetrics(1) }.max(CLIENT_H),
    }
}

/// Computes the initial centered `(x, y, width, height)` for the main Settings window,
/// restoring `saved_height_logical` (96-DPI client pixels) while clamping cleanly inside
/// the monitor work area (`rc_work`, excluding taskbar) and never shrinking below `CLIENT_H`.
fn compute_initial_settings_window_rect(
    dpi: u32,
    saved_height_logical: Option<i32>,
    work_rc: RECT,
) -> (i32, i32, i32, i32) {
    let (win_w, min_win_h) = outer_size_for_client(dpi, CLIENT_W, CLIENT_H);
    let desired_h = sanitize_settings_window_height(saved_height_logical).unwrap_or(CLIENT_H);
    let (_, desired_win_h) = outer_size_for_client(dpi, CLIENT_W, desired_h);
    let work_w = work_rc.right - work_rc.left;
    let work_h = (work_rc.bottom - work_rc.top).max(min_win_h);
    let win_h = desired_win_h.clamp(min_win_h, work_h);
    let win_x = work_rc.left + ((work_w - win_w) / 2).max(0);
    let win_y = work_rc.top + ((work_h - win_h) / 2).max(0);
    (win_x, win_y, win_w, win_h)
}

const CLIENT_W: i32 = 780;
const CLIENT_H: i32 = DEFAULT_SETTINGS_WINDOW_HEIGHT_LOGICAL;
const TITLEBAR_H: i32 = 42;

// Child EDIT Control IDs
const IDC_EDIT_NAME: usize = 1010;
const IDC_EDIT_LABEL: usize = 1013;
const IDC_EDIT_HOST: usize = 1020;
const IDC_EDIT_PORT: usize = 1021;
const IDC_EDIT_USER: usize = 1022;
const IDC_EDIT_KEYPATH: usize = 1024;
const IDC_EDIT_SECRET: usize = 1026;
const IDC_EDIT_HOSTKEY_VAL: usize = 1028;
const IDC_EDIT_PATH_OR_ROOT: usize = 1031;
const IDC_EDIT_CHUNK_MIB: usize = 1040;
const IDC_EDIT_CACHE_MIB: usize = 1041;
const IDC_EDIT_CONCURRENCY: usize = 1042;

static CLASS_REGISTERED: AtomicBool = AtomicBool::new(false);
static SETTINGS_HWND: AtomicIsize = AtomicIsize::new(0);

fn backend_items() -> [&'static str; 11] {
    [
        t("backend.desc.sftp"),
        t("backend.desc.ftp"),
        t("backend.desc.webdav"),
        t("backend.desc.smb"),
        t("backend.desc.nfs"),
        t("backend.desc.http_dir"),
        t("backend.desc.s3"),
        t("backend.desc.onedrive"),
        t("backend.desc.dropbox"),
        t("backend.desc.gdrive"),
        t("backend.desc.local"),
    ]
}

fn auth_items() -> [&'static str; 3] {
    [
        t("auth.sftp.password"),
        t("auth.sftp.key_file"),
        t("auth.sftp.key_inline"),
    ]
}

fn ftp_security_items() -> [&'static str; 3] {
    [
        t("sec.ftp.explicit_tls"),
        t("sec.ftp.implicit_tls"),
        t("sec.ftp.plain"),
    ]
}

fn hostkey_items() -> [&'static str; 3] {
    [t("hk.sftp.tofu"), t("hk.sftp.strict"), t("hk.sftp.pin")]
}

fn tls_trust_items() -> [&'static str; 3] {
    [t("tls.tofu"), t("tls.system"), t("tls.pin")]
}

const AUTO_MOUNT_DELAY_PRESETS: [u16; 6] = [0, 5, 10, 15, 30, 60];

fn format_delay_chip(secs: u16) -> String {
    let clamped = clamp_auto_mount_delay_secs(secs);
    if clamped == 0 {
        String::from(t("edit.opt.delay_immediate"))
    } else {
        let s = clamped.to_string();
        tf("edit.opt.delay_secs", &[("secs", s.as_str())])
    }
}

fn format_waiting_subtitle(ep_summary: &str, remaining_secs: u16, retry_attempt: u8) -> String {
    let secs_s = remaining_secs.to_string();
    if retry_attempt == 0 {
        tf(
            "dash.status_waiting_delay",
            &[("secs", secs_s.as_str()), ("endpoint", ep_summary)],
        )
    } else {
        let attempt_s = retry_attempt.to_string();
        let max_s = BOOT_RETRY_BACKOFF_SECS.len().to_string();
        tf(
            "dash.status_waiting_retry",
            &[
                ("attempt", attempt_s.as_str()),
                ("max", max_s.as_str()),
                ("secs", secs_s.as_str()),
                ("endpoint", ep_summary),
            ],
        )
    }
}

fn backend_kind_to_index(kind: ProfileBackendKind) -> usize {
    match kind {
        ProfileBackendKind::Sftp => 0,
        ProfileBackendKind::Ftp => 1,
        ProfileBackendKind::WebDav => 2,
        ProfileBackendKind::Smb => 3,
        ProfileBackendKind::Nfs => 4,
        ProfileBackendKind::HttpDir => 5,
        ProfileBackendKind::S3 => 6,
        ProfileBackendKind::OneDrive => 7,
        ProfileBackendKind::Dropbox => 8,
        ProfileBackendKind::GoogleDrive => 9,
        ProfileBackendKind::LocalFolder => 10,
    }
}

fn index_to_backend_kind(idx: usize) -> ProfileBackendKind {
    match idx {
        0 => ProfileBackendKind::Sftp,
        1 => ProfileBackendKind::Ftp,
        2 => ProfileBackendKind::WebDav,
        3 => ProfileBackendKind::Smb,
        4 => ProfileBackendKind::Nfs,
        5 => ProfileBackendKind::HttpDir,
        6 => ProfileBackendKind::S3,
        7 => ProfileBackendKind::OneDrive,
        8 => ProfileBackendKind::Dropbox,
        9 => ProfileBackendKind::GoogleDrive,
        _ => ProfileBackendKind::LocalFolder,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ViewMode {
    /// Clean main drive list dashboard with 1-click mount/open/edit/delete buttons.
    Dashboard,
    /// Full-width Windows 11 Settings style profile add/edit page.
    EditProfile { is_new: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BannerKind {
    Success,
    Info,
    Warning,
    Error,
}

struct InlineBanner {
    kind: BannerKind,
    text: String,
    expires_at: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HotSpot {
    // Unified Custom Title Bar caption buttons
    CaptionMinimize,
    CaptionClose,

    // Dashboard view hotspots
    DashAddDrive,
    DashEmptyAddDrive,
    DashTools,
    DashOpenFeedback,
    DashOpenAbout,
    DashRowMount(usize),
    DashRowExplore(usize),
    DashRowEdit(usize),
    DashRowDelete(usize),
    DashRowVolumeBar(usize, Option<usize>),
    DashRowBody(usize),
    DashScrollThumb,
    DashScrollTrack,
    ToggleWinStartup,
    ToggleNotifications,
    WinFspInstallBtn,
    DashLanguageDropdown,

    // Shared banner
    DismissBanner,

    // EditProfile view hotspots
    EditBack,
    EditTestConn,
    EditDuplicate,
    DropBackend,
    BtnDiscoverLan,
    DropDrive,
    DropMountMode,
    DropAuth,
    DropHostKey,
    BtnResetTlsTrust,
    BtnBrowseKey,
    BtnBrowseKh,
    BtnBrowseRoot,
    BtnToggleSecretReveal,
    BtnOAuthImportJson,
    BtnOAuthConsole,
    BtnOAuthLogin,
    ToggleAutoMount,
    DropAutoMountDelay,
    ToggleReadOnly,
    ToggleFileLock,
    BtnFileLockHelp,
    AccordionAdvanced,
    ToggleBackendOpt,
    BtnBackendOptHelp,
    ToggleDiskCache,
    BtnOpenDiskCache,
    EditSaveAndConnect,
    EditSaveAndReconnect,
    EditSaveOnly,
    EditCancel,
    InputBox(isize),
}

struct DashRowLayout {
    idx: usize,
    card_rc: RECT,
    vol_widget_rc: RECT,
    btn_mount: RECT,
    btn_explore: RECT,
    btn_edit: RECT,
    btn_delete: RECT,
}

#[derive(Clone)]
struct EditBoxSpec {
    hwnd: isize,
    box_rc: RECT,
    visible: bool,
    read_only: bool,
}

#[derive(Clone)]
struct DropdownSpec {
    spot: HotSpot,
    value_text: String,
    box_rc: RECT,
}

#[derive(Clone)]
struct ActionBtnSpec {
    spot: HotSpot,
    icon: &'static str,
    label: String,
    style: ButtonStyle,
    rc: RECT,
    enabled: bool,
    bold: bool,
}

struct RowLabel {
    text: &'static str,
    rc: RECT,
}

struct CardDivider {
    x1: i32,
    x2: i32,
    y: i32,
}

struct EditLayoutPlan {
    rc_caption_min: RECT,
    rc_caption_close: RECT,
    rc_back: RECT,
    rc_test_conn: RECT,
    rc_duplicate: Option<RECT>,
    rc_banner: Option<(RECT, RECT)>, // (banner_rc, dismiss_rc)

    rc_conn_card: RECT,
    row_labels: Vec<RowLabel>,
    dividers: Vec<CardDivider>,
    edits: Vec<EditBoxSpec>,
    rc_secret_eye: Option<RECT>,
    dropdowns: Vec<DropdownSpec>,
    buttons: Vec<ActionBtnSpec>,

    rc_opts_card: RECT,
    rc_toggle_automount: RECT,
    rc_toggle_readonly: RECT,
    rc_help_filelock: RECT,
    rc_toggle_filelock: RECT,

    rc_adv_card: RECT,
    rc_adv_header: RECT,
    adv_opt_switch: Option<(&'static str, RECT, RECT)>, // (title, toggle_rc, help_rc)
    adv_disk_cache_toggle: Option<RECT>,
    adv_inline_tags: Vec<(&'static str, RECT)>,

    footer_buttons: Vec<ActionBtnSpec>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DashDragMode {
    Scrollbar { grab_offset_y: i32 },
    PendingCard { row_idx: usize, start_y: i32 },
    ReorderingCard { from_idx: usize, target_slot: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TooltipKey {
    Hot(HotSpot),
    DisabledExplore(usize),
    DisabledDelete(usize),
    RowTitle(usize),
    RowStatus(usize),
}

struct ActiveTooltip {
    key: TooltipKey,
    anchor_rc: RECT,
    text: String,
    visible: bool,
}

#[derive(Clone, Debug)]
struct RateSample {
    last_at: Instant,
    read_bytes: u64,
    write_bytes: u64,
    down_bps: f64,
    up_bps: f64,
    pending_uploads: usize,
    active_upload: Option<ActiveUploadProgress>,
}

struct DashLayoutPlan {
    rc_caption_min: RECT,
    rc_caption_close: RECT,
    rc_btn_add: RECT,
    rc_btn_tools: RECT,
    rc_btn_feedback: RECT,
    rc_btn_about: RECT,
    rc_banner: Option<(RECT, RECT)>,
    rc_list_clip: RECT,
    rc_empty_add: Option<RECT>,
    rows: Vec<DashRowLayout>,
    rc_scroll_track: RECT,
    rc_scroll_thumb: Option<RECT>,
    max_scroll_logical: i32,
    rc_bottom_bar: RECT,
    rc_toggle_startup: RECT,
    rc_notif_label: RECT,
    rc_toggle_notifs: RECT,
    rc_winfsp_btn: Option<RECT>,
    rc_lang_dropdown: RECT,
}

struct SettingsState {
    hwnd_self: isize,
    dpi: u32,
    window_active: bool,
    /// Client height in physical pixels right after creation (or last persisted resize) so
    /// opening/closing without resizing never overwrites the remembered logical height.
    initial_client_h_px: i32,
    /// Latest normal (`SIZE_RESTORED`, non-minimized) 96-DPI logical client height after a
    /// resize, awaiting persistence on `WM_EXITSIZEMOVE` or window destruction.
    pending_saved_height_logical: Option<i32>,
    palette: FluentPalette,
    fonts: FluentFonts,
    brushes: FluentBrushes,

    manager: Arc<MountManager>,
    app_icon: isize,

    view: ViewMode,
    rows: Vec<(DriveProfile, MountState)>,
    dash_scroll: i32,
    selected_row: Option<usize>,
    dash_drag: Option<DashDragMode>,
    last_pending_uploads: usize,
    transfer_rates: HashMap<String, RateSample>,
    tooltip: Option<ActiveTooltip>,
    tooltip_popup: FluentTooltipPopup,
    last_mouse_pt: (i32, i32),
    popup_menu_open: bool,

    editing_profile: DriveProfile,
    drive_choices: Vec<String>,
    sel_backend_idx: usize,
    sel_drive_idx: usize,
    sel_mount_mode_idx: usize,
    sel_auth_idx: usize,
    sel_hostkey_idx: usize,

    val_win_startup: bool,
    /// Cached WinFsp installation check (refreshed on open, `WM_ACTIVATE`, and after guide prompt)
    /// to avoid querying `HKLM\SOFTWARE\WinFsp` + filesystem probes on every `WM_NCHITTEST`/`WM_PAINT`.
    winfsp_missing: bool,
    val_notifications: NotificationMode,
    val_automount: bool,
    val_automount_delay_secs: u16,
    val_readonly: bool,
    val_file_lock: bool,
    val_backend_opt: bool,
    val_use_disk_cache: bool,
    advanced_open: bool,
    default_password_char: usize,
    secret_revealed: bool,
    initial_edit_fingerprint: String,

    hovered: Option<HotSpot>,
    pressed: Option<HotSpot>,
    tracking_mouse: bool,
    banner: Option<InlineBanner>,
    spinner_timer_active: bool,
    spinner_deg: f32,

    oauth_cancel: Option<Arc<AtomicBool>>,
    #[allow(clippy::type_complexity)]
    oauth_result: Arc<Mutex<Option<(String, OAuthProvider, Result<OAuthTokenResult, String>)>>>,

    test_conn_busy: bool,
    #[allow(clippy::type_complexity)]
    test_conn_result: Arc<Mutex<Option<(DriveProfile, Result<ConnectionTestReport, ConnectFailure>)>>>,

    mdns_busy: bool,
    mdns_result: Arc<Mutex<Option<Vec<DiscoveredLanService>>>>,

    ed_name: isize,
    ed_label: isize,
    ed_host: isize,
    ed_port: isize,
    ed_user: isize,
    ed_keypath: isize,
    ed_secret: isize,
    ed_hostkey_val: isize,
    ed_path_or_root: isize,
    ed_chunk_mib: isize,
    ed_cache_mib: isize,
    ed_concurrency: isize,
}

/// Returns the currently open Settings window `HWND` (`0` when closed and freed).
pub fn settings_window_hwnd() -> isize {
    let h = SETTINGS_HWND.load(Ordering::Acquire);
    if h != 0 && unsafe { IsWindow(h) } != 0 {
        h
    } else {
        0
    }
}

/// Notifies the Settings window (if currently open) to refresh profile mount statuses & app toggles.
pub fn refresh_settings_if_open() {
    let hwnd = settings_window_hwnd();
    if hwnd == 0 {
        return;
    }
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut SettingsState;
    if !ptr.is_null() {
        let st = unsafe { &mut *ptr };
        let prev_errors: Vec<(String, MountState)> = st
            .rows
            .iter()
            .map(|(p, s)| (p.id.clone(), s.clone()))
            .collect();
        st.rows = st.manager.snapshot();
        for (p, s) in &st.rows {
            if let MountState::Error(err) = s {
                let was_same = prev_errors
                    .iter()
                    .any(|(id, old)| id == &p.id && old == s);
                if !was_same {
                    st.banner = Some(InlineBanner {
                        kind: BannerKind::Error,
                        text: tf(
                            "banner.mount_failed",
                            &[("name", p.name.as_str()), ("error", err.as_str())],
                        ),
                        expires_at: Instant::now() + Duration::from_secs(16),
                    });
                }
            }
        }
        st.val_win_startup = is_windows_startup_enabled();
        st.val_notifications = st.manager.notification_mode();
        st.last_pending_uploads = st.manager.total_pending_uploads();
        let _ = st.sample_dashboard_transfer_rates();
        if let Some(sel) = st.selected_row {
            if st.rows.is_empty() {
                st.selected_row = None;
            } else if sel >= st.rows.len() {
                st.selected_row = Some(st.rows.len() - 1);
            }
        }
        st.clamp_dash_scroll();
        st.refresh_fonts_if_locale_changed();
        st.sync_spinner_timer();
        st.sync_edit_controls();
    }
}

/// Pre-translates Dashboard keyboard shortcuts and arrow navigation before `IsDialogMessageW`
/// so dialog focus-cycling never swallows arrow/Enter/Space keys in Dashboard mode.
pub fn pre_translate_settings_message(settings_hwnd: isize, msg: &MSG) -> bool {
    if settings_hwnd == 0 || (msg.message != WM_KEYDOWN && msg.message != WM_SYSKEYDOWN) {
        return false;
    }
    if msg.hwnd != settings_hwnd && unsafe { IsChild(settings_hwnd, msg.hwnd) } == 0 {
        return false;
    }
    let ptr = unsafe { GetWindowLongPtrW(settings_hwnd, GWLP_USERDATA) } as *mut SettingsState;
    if ptr.is_null() {
        return false;
    }
    let st = unsafe { &mut *ptr };
    if st.view != ViewMode::Dashboard {
        return false;
    }
    st.handle_dashboard_key(settings_hwnd, msg.w_param)
}

/// Closes and destroys the Settings window if currently open.
pub fn close_settings_if_open() {
    let hwnd = settings_window_hwnd();
    if hwnd != 0 {
        unsafe {
            DestroyWindow(hwnd);
        }
    }
}

/// Creates and displays the Settings window on demand, or brings it to front if already open.
pub fn show_settings_window(manager: Arc<MountManager>, app_icon: isize) -> isize {
    create_settings_window_inner(manager, app_icon, true)
}

fn create_settings_window_inner(
    manager: Arc<MountManager>,
    app_icon: isize,
    show_now: bool,
) -> isize {
    let existing = settings_window_hwnd();
    if existing != 0 {
        if show_now {
            unsafe {
                ShowWindow(existing, SW_RESTORE);
                ShowWindow(existing, SW_SHOW);
                SetForegroundWindow(existing);
            }
        }
        return existing;
    }

    let h_inst = unsafe { GetModuleHandleW(core::ptr::null()) };
    let cls_w = to_wide(SETTINGS_CLASS_NAME);

    if !CLASS_REGISTERED.swap(true, Ordering::SeqCst) {
        let wc = WNDCLASSEXW {
            cb_size: size_of::<WNDCLASSEXW>() as u32,
            style: CS_DBLCLKS,
            lpfn_wnd_proc: Some(settings_wnd_proc),
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: h_inst,
            h_icon: app_icon,
            h_cursor: unsafe { LoadCursorW(0, IDC_ARROW) },
            hbr_background: 0,
            lpsz_menu_name: core::ptr::null(),
            lpsz_class_name: cls_w.as_ptr(),
            h_icon_sm: app_icon,
        };
        unsafe {
            RegisterClassExW(&wc);
        }
    }

    let dpi = unsafe {
        let d = GetDpiForSystem();
        if d == 0 { 96 } else { d }
    };

    let work_rc = primary_monitor_work_area();
    let saved_h = manager.settings_window_height_logical();
    let (win_x, win_y, win_w, win_h) = compute_initial_settings_window_rect(dpi, saved_h, work_rc);

    let title_w = to_wide("VeloMount");
    let hwnd = unsafe {
        CreateWindowExW(
            SETTINGS_EX_STYLE,
            cls_w.as_ptr(),
            title_w.as_ptr(),
            SETTINGS_WIN_STYLE,
            win_x,
            win_y,
            win_w,
            win_h,
            0,
            0,
            h_inst,
            core::ptr::null_mut(),
        )
    };
    if hwnd == 0 {
        return 0;
    }

    let palette = FluentPalette::from_system();
    enable_win11_custom_titlebar(hwnd, &palette);
    unsafe {
        SetWindowPos(
            hwnd,
            0,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        );
    }
    let mut init_crc = RECT::default();
    unsafe {
        GetClientRect(hwnd, &mut init_crc);
    }
    let initial_client_h_px = init_crc.bottom;
    let fonts = FluentFonts::new(dpi);
    let brushes = FluentBrushes::new(&palette);

    let edit_cls = to_wide("EDIT");
    let mk_edit = |extra_style: u32, id: usize| -> isize {
        let empty = [0u16];
        let ch = unsafe {
            CreateWindowExW(
                0,
                edit_cls.as_ptr(),
                empty.as_ptr(),
                WS_CHILD | WS_TABSTOP | ES_AUTOHSCROLL | extra_style,
                0,
                0,
                10,
                10,
                hwnd,
                id as isize,
                h_inst,
                core::ptr::null_mut(),
            )
        };
        if ch != 0 {
            unsafe {
                SendMessageW(ch, WM_SETFONT, fonts.body as usize, 1);
            }
        }
        ch
    };

    let ed_name = mk_edit(0, IDC_EDIT_NAME);
    let ed_label = mk_edit(0, IDC_EDIT_LABEL);
    let ed_host = mk_edit(0, IDC_EDIT_HOST);
    let ed_port = mk_edit(0, IDC_EDIT_PORT);
    let ed_user = mk_edit(0, IDC_EDIT_USER);
    let ed_keypath = mk_edit(0, IDC_EDIT_KEYPATH);
    let ed_secret = mk_edit(ES_PASSWORD, IDC_EDIT_SECRET);
    let ed_hostkey_val = mk_edit(0, IDC_EDIT_HOSTKEY_VAL);
    let ed_path_or_root = mk_edit(0, IDC_EDIT_PATH_OR_ROOT);
    let ed_chunk_mib = mk_edit(0, IDC_EDIT_CHUNK_MIB);
    let ed_cache_mib = mk_edit(0, IDC_EDIT_CACHE_MIB);
    let ed_concurrency = mk_edit(0, IDC_EDIT_CONCURRENCY);

    let default_password_char = {
        let ch = if ed_secret != 0 {
            unsafe { SendMessageW(ed_secret, EM_GETPASSWORDCHAR, 0, 0) as usize }
        } else {
            0
        };
        if ch != 0 { ch } else { '●' as usize }
    };

    let rows = manager.snapshot();
    let mut state = Box::new(SettingsState {
        hwnd_self: hwnd,
        dpi,
        window_active: true,
        initial_client_h_px,
        pending_saved_height_logical: None,
        palette,
        fonts,
        brushes,
        manager,
        app_icon,
        view: ViewMode::Dashboard,
        rows,
        dash_scroll: 0,
        selected_row: None,
        dash_drag: None,
        last_pending_uploads: 0,
        transfer_rates: HashMap::new(),
        tooltip: None,
        tooltip_popup: FluentTooltipPopup::new(),
        last_mouse_pt: (-1, -1),
        popup_menu_open: false,
        editing_profile: DriveProfile::default(),
        drive_choices: Vec::new(),
        sel_backend_idx: 0,
        sel_drive_idx: 0,
        sel_mount_mode_idx: 0,
        sel_auth_idx: 0,
        sel_hostkey_idx: 0,
        val_win_startup: is_windows_startup_enabled(),
        winfsp_missing: is_winfsp_missing(),
        val_notifications: NotificationMode::ErrorsOnly,
        val_automount: false,
        val_automount_delay_secs: 0,
        val_readonly: false,
        val_file_lock: false,
        val_backend_opt: false,
        val_use_disk_cache: true,
        advanced_open: false,
        default_password_char,
        secret_revealed: false,
        initial_edit_fingerprint: String::new(),
        hovered: None,
        pressed: None,
        tracking_mouse: false,
        banner: None,
        spinner_timer_active: false,
        spinner_deg: 0.0,
        oauth_cancel: None,
        oauth_result: Arc::new(Mutex::new(None)),
        test_conn_busy: false,
        test_conn_result: Arc::new(Mutex::new(None)),
        mdns_busy: false,
        mdns_result: Arc::new(Mutex::new(None)),
        ed_name,
        ed_label,
        ed_host,
        ed_port,
        ed_user,
        ed_keypath,
        ed_secret,
        ed_hostkey_val,
        ed_path_or_root,
        ed_chunk_mib,
        ed_cache_mib,
        ed_concurrency,
    });
    state.val_notifications = state.manager.notification_mode();
    state.last_pending_uploads = state.manager.total_pending_uploads();
    state
        .manager
        .trigger_mounted_volume_space_refresh_if_stale();
    let _ = state.sample_dashboard_transfer_rates();
    state.sync_spinner_timer();
    state.sync_edit_controls();

    let raw_ptr = Box::into_raw(state);
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_ptr as isize);
        SetTimer(hwnd, TIMER_STATUS_REFRESH, 800, core::ptr::null());
        SETTINGS_HWND.store(hwnd, Ordering::Release);
        if show_now {
            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);
            SetForegroundWindow(hwnd);
            SetFocus(hwnd);
        }
    }
    hwnd
}

fn format_profile_endpoint_summary(p: &DriveProfile) -> String {
    let root = if p.remote_root.trim().is_empty() {
        "/"
    } else {
        p.remote_root.trim()
    };
    match p.backend_kind {
        ProfileBackendKind::Sftp => {
            let host = if p.sftp_host.trim().is_empty() {
                t("dash.summary_host_unset")
            } else {
                p.sftp_host.trim()
            };
            let user_prefix = if p.sftp_user.trim().is_empty() {
                String::new()
            } else {
                format!("{}@", p.sftp_user.trim())
            };
            let port_suffix = if p.sftp_port == 22 || p.sftp_port == 0 {
                String::new()
            } else {
                format!(":{}", p.sftp_port)
            };
            format!("{user_prefix}{host}{port_suffix}   ·   {root}")
        }
        ProfileBackendKind::Ftp => {
            let host = if p.ftp_host.trim().is_empty() {
                t("dash.summary_host_unset")
            } else {
                p.ftp_host.trim()
            };
            let scheme = match p.ftp_security {
                FtpSecurityKind::ExplicitTls => "ftpes",
                FtpSecurityKind::ImplicitTls => "ftps",
                FtpSecurityKind::Plain => "ftp",
            };
            format!("{scheme}://{host}:{}   ·   {root}", p.ftp_port.max(1))
        }
        ProfileBackendKind::WebDav => {
            let ep = if p.webdav_endpoint.trim().is_empty() {
                t("dash.summary_webdav_unset")
            } else {
                p.webdav_endpoint.trim()
            };
            format!("{ep}   ·   {root}")
        }
        ProfileBackendKind::Smb => {
            let host = if p.smb_host.trim().is_empty() {
                t("dash.summary_host_unset")
            } else {
                p.smb_host.trim()
            };
            let share = if p.smb_share.trim().is_empty() {
                "share"
            } else {
                p.smb_share.trim()
            };
            let port_s = if p.smb_port == 445 || p.smb_port == 0 {
                String::new()
            } else {
                format!(":{}", p.smb_port)
            };
            format!("\\\\{host}{port_s}\\{share}   ·   {root}")
        }
        ProfileBackendKind::Nfs => {
            let host = if p.nfs_host.trim().is_empty() {
                t("dash.summary_host_unset")
            } else {
                p.nfs_host.trim()
            };
            format!("nfs://{host}:{}   ·   {root}", p.nfs_port.max(1))
        }
        ProfileBackendKind::HttpDir => {
            let ep = if p.http_endpoint.trim().is_empty() {
                t("dash.summary_http_unset")
            } else {
                p.http_endpoint.trim()
            };
            tf("dash.summary_http_ro", &[("endpoint", ep)])
        }
        ProfileBackendKind::S3 => {
            let b = if p.s3_bucket.trim().is_empty() {
                "bucket"
            } else {
                p.s3_bucket.trim()
            };
            let r = if p.s3_region.trim().is_empty() {
                "us-east-1"
            } else {
                p.s3_region.trim()
            };
            format!("s3://{b} ({r})   ·   {root}")
        }
        ProfileBackendKind::OneDrive => {
            let auth = if p.has_saved_oauth_refresh_token() || p.has_saved_secret() {
                t("dash.summary_oauth_ready")
            } else {
                t("dash.summary_oauth_needed")
            };
            format!("Microsoft OneDrive ({auth})   ·   {root}")
        }
        ProfileBackendKind::Dropbox => {
            let auth = if p.has_saved_oauth_refresh_token() || p.has_saved_secret() {
                t("dash.summary_oauth_ready")
            } else {
                t("dash.summary_oauth_needed")
            };
            format!("Dropbox ({auth})   ·   {root}")
        }
        ProfileBackendKind::GoogleDrive => {
            let auth = if p.has_saved_oauth_refresh_token() || p.has_saved_secret() {
                t("dash.summary_oauth_ready")
            } else {
                t("dash.summary_oauth_needed")
            };
            format!("Google Drive ({auth})   ·   {root}")
        }
        ProfileBackendKind::LocalFolder => {
            if p.local_backing_path.trim().is_empty() {
                String::from(t("dash.summary_local_unset"))
            } else {
                p.local_backing_path.trim().to_string()
            }
        }
    }
}

impl SettingsState {
    fn effective_dpi(&self) -> u32 {
        let d = unsafe { GetDpiForWindow(self.hwnd_self) };
        if d == 0 { self.dpi } else { d }
    }

    fn extra_height_px(&self) -> i32 {
        if self.hwnd_self == 0 {
            return 0;
        }
        let mut crc = RECT::default();
        unsafe {
            GetClientRect(self.hwnd_self, &mut crc);
        }
        (crc.bottom - scale_dpi(CLIENT_H, self.effective_dpi())).max(0)
    }

    fn record_resized_height(&mut self, hwnd: isize) {
        if hwnd == 0 || unsafe { IsIconic(hwnd) } != 0 {
            return;
        }
        let mut crc = RECT::default();
        if unsafe { GetClientRect(hwnd, &mut crc) } == 0 || crc.bottom <= 0 {
            return;
        }
        if self.pending_saved_height_logical.is_some() || crc.bottom != self.initial_client_h_px {
            let logical_h = unscale_dpi(crc.bottom, self.effective_dpi()).max(CLIENT_H);
            self.pending_saved_height_logical = Some(logical_h);
        }
    }

    fn persist_window_height_if_dirty(&mut self) {
        if let Some(h) = self.pending_saved_height_logical.take() {
            let _ = self.manager.set_settings_window_height_logical(h);
            if self.hwnd_self != 0 && unsafe { IsIconic(self.hwnd_self) } == 0 {
                let mut crc = RECT::default();
                if unsafe { GetClientRect(self.hwnd_self, &mut crc) } != 0 && crc.bottom > 0 {
                    self.initial_client_h_px = crc.bottom;
                }
            }
        }
    }

    fn clamp_dash_scroll(&mut self) {
        let max_s = self.compute_dashboard_layout().max_scroll_logical;
        self.dash_scroll = self.dash_scroll.clamp(0, max_s);
    }

    fn ensure_row_visible(&mut self, idx: usize) {
        if idx >= self.rows.len() {
            return;
        }
        let d = self.effective_dpi();
        let plan = self.compute_dashboard_layout();
        let view_h_px = (plan.rc_list_clip.bottom - plan.rc_list_clip.top).max(1);
        let view_h_logical = ((view_h_px as i64 * 96) / (d.max(1) as i64)) as i32;
        let row_top = (idx as i32) * 80;
        let row_bottom = row_top + 76;
        if row_top < self.dash_scroll {
            self.dash_scroll = row_top.clamp(0, plan.max_scroll_logical);
        } else if row_bottom > self.dash_scroll + view_h_logical {
            self.dash_scroll = (row_bottom - view_h_logical).clamp(0, plan.max_scroll_logical);
        }
    }

    fn dismiss_tooltip(&mut self) -> bool {
        if self.hwnd_self != 0 {
            unsafe {
                KillTimer(self.hwnd_self, TIMER_TOOLTIP_DELAY);
            }
        }
        let was_vis = self.tooltip.as_ref().is_some_and(|t| t.visible);
        self.tooltip = None;
        self.tooltip_popup.hide();
        was_vis
    }

    fn present_tooltip_popup(&mut self) {
        if self.dash_drag.is_some() || self.hwnd_self == 0 {
            self.tooltip_popup.hide();
            return;
        }
        let d = self.effective_dpi();
        if let Some(ref tip) = self.tooltip {
            if tip.visible {
                self.tooltip_popup.show(
                    self.hwnd_self,
                    tip.anchor_rc,
                    &tip.text,
                    self.fonts.body,
                    &self.palette,
                    d,
                );
                return;
            }
        }
        self.tooltip_popup.hide();
    }

    fn has_active_spinner(&self) -> bool {
        match self.view {
            ViewMode::Dashboard => self
                .rows
                .iter()
                .any(|(_, s)| matches!(s, MountState::Connecting | MountState::Unmounting)),
            ViewMode::EditProfile { .. } => {
                let ms = self.current_editing_mount_state();
                self.test_conn_busy
                    || self.mdns_busy
                    || self.oauth_cancel.is_some()
                    || matches!(ms, MountState::Connecting | MountState::Unmounting)
            }
        }
    }

    /// Samples lock-free byte counters across mounted drives while Dashboard is visible.
    /// Returns `true` ONLY when active transfer speeds or upload progress visually changed
    /// (avoiding idle GDI repaints when all drives sit at `0 B/s`).
    fn sample_dashboard_transfer_rates(&mut self) -> bool {
        let now = Instant::now();
        let mut changed = false;
        let mounted_ids: Vec<String> = self
            .rows
            .iter()
            .filter_map(|(p, st)| {
                if matches!(st, MountState::Mounted { .. }) {
                    Some(p.id.clone())
                } else {
                    None
                }
            })
            .collect();

        let prev_len = self.transfer_rates.len();
        self.transfer_rates
            .retain(|id, _| mounted_ids.iter().any(|m| m == id));
        if self.transfer_rates.len() != prev_len {
            changed = true;
        }

        for pid in mounted_ids {
            let Some(snap) = self.manager.profile_transfer_snapshot(&pid) else {
                continue;
            };
            if let Some(prev) = self.transfer_rates.get_mut(&pid) {
                let dt = now.saturating_duration_since(prev.last_at).as_secs_f64();
                let (down_bps, up_bps) = if dt >= 0.20 {
                    let dr = snap.total_read_bytes.saturating_sub(prev.read_bytes) as f64 / dt;
                    let dw = snap.total_write_bytes.saturating_sub(prev.write_bytes) as f64 / dt;
                    prev.last_at = now;
                    prev.read_bytes = snap.total_read_bytes;
                    prev.write_bytes = snap.total_write_bytes;
                    (dr, dw)
                } else {
                    (prev.down_bps, prev.up_bps)
                };

                let was_active =
                    prev.down_bps >= 1024.0 || prev.up_bps >= 1024.0 || prev.pending_uploads > 0;
                let now_active =
                    down_bps >= 1024.0 || up_bps >= 1024.0 || snap.pending_uploads > 0;
                let was_writing = prev.up_bps >= 1024.0 || prev.pending_uploads > 0;
                let now_writing = up_bps >= 1024.0 || snap.pending_uploads > 0;
                if was_writing && !now_writing {
                    self.manager
                        .trigger_profile_volume_space_refresh_after_write(&pid);
                }
                if was_active
                    || now_active
                    || prev.pending_uploads != snap.pending_uploads
                    || prev.active_upload != snap.active_upload
                {
                    changed = true;
                }
                prev.down_bps = down_bps;
                prev.up_bps = up_bps;
                prev.pending_uploads = snap.pending_uploads;
                prev.active_upload = snap.active_upload;
            } else {
                if snap.pending_uploads > 0 {
                    changed = true;
                }
                self.transfer_rates.insert(
                    pid,
                    RateSample {
                        last_at: now,
                        read_bytes: snap.total_read_bytes,
                        write_bytes: snap.total_write_bytes,
                        down_bps: 0.0,
                        up_bps: 0.0,
                        pending_uploads: snap.pending_uploads,
                        active_upload: snap.active_upload,
                    },
                );
            }
        }
        changed
    }

    fn format_mounted_card_status(
        &self,
        prof: &DriveProfile,
        ep_summary: &str,
    ) -> (String, Color) {
        let p = &self.palette;
        if let Some(sample) = self.transfer_rates.get(&prof.id) {
            if sample.pending_uploads > 0 {
                let rate_suffix = if sample.up_bps >= 1024.0 {
                    format!("   ·   ↑ {}", format_human_rate(sample.up_bps))
                } else {
                    String::new()
                };
                if let Some(ref prog) = sample.active_upload {
                    if prog.total_bytes > 0 && prog.uploaded_bytes > 0 {
                        let pct = ((prog.uploaded_bytes as f64 / prog.total_bytes as f64) * 100.0)
                            .round()
                            .clamp(0.0, 100.0) as u32;
                        let line = if sample.pending_uploads > 1 {
                            tf(
                                "dash.status_uploading_multi_pct",
                                &[
                                    ("count", &sample.pending_uploads.to_string()),
                                    ("file", prog.file_name.as_str()),
                                    ("pct", &pct.to_string()),
                                    ("rate", rate_suffix.as_str()),
                                ],
                            )
                        } else {
                            tf(
                                "dash.status_uploading_pct",
                                &[
                                    ("file", prog.file_name.as_str()),
                                    ("pct", &pct.to_string()),
                                    ("rate", rate_suffix.as_str()),
                                ],
                            )
                        };
                        return (line, p.warning_text);
                    }
                    let sz_s = format_human_bytes(prog.total_bytes);
                    return (
                        tf(
                            "dash.status_uploading_file",
                            &[
                                ("file", prog.file_name.as_str()),
                                ("size", sz_s.as_str()),
                                ("rate", rate_suffix.as_str()),
                            ],
                        ),
                        p.warning_text,
                    );
                }
                return (
                    tf(
                        "dash.status_connected_uploading",
                        &[
                            ("count", &sample.pending_uploads.to_string()),
                            ("endpoint", ep_summary),
                        ],
                    ),
                    p.warning_text,
                );
            }

            let down_on = sample.down_bps >= 1024.0;
            let up_on = sample.up_bps >= 1024.0;
            if down_on || up_on {
                let rates_s = match (down_on, up_on) {
                    (true, true) => format!(
                        "↓ {}  ·  ↑ {}",
                        format_human_rate(sample.down_bps),
                        format_human_rate(sample.up_bps)
                    ),
                    (true, false) => format!("↓ {}", format_human_rate(sample.down_bps)),
                    (false, true) => format!("↑ {}", format_human_rate(sample.up_bps)),
                    (false, false) => String::new(),
                };
                return (
                    tf(
                        "dash.status_transfer",
                        &[("rates", rates_s.as_str()), ("endpoint", ep_summary)],
                    ),
                    p.accent_indicator,
                );
            }
        }

        let pending_up = self.manager.profile_pending_uploads(&prof.id);
        if pending_up > 0 {
            (
                tf(
                    "dash.status_connected_uploading",
                    &[
                        ("count", &pending_up.to_string()),
                        ("endpoint", ep_summary),
                    ],
                ),
                p.warning_text,
            )
        } else {
            (
                tf("dash.status_connected", &[("endpoint", ep_summary)]),
                p.text_secondary,
            )
        }
    }

    fn sync_spinner_timer(&mut self) {
        if self.hwnd_self == 0 {
            return;
        }
        let want = self.has_active_spinner();
        if want && !self.spinner_timer_active {
            self.spinner_timer_active = true;
            unsafe {
                SetTimer(self.hwnd_self, TIMER_BUSY_SPINNER, 70, core::ptr::null());
            }
        } else if !want && self.spinner_timer_active {
            self.spinner_timer_active = false;
            unsafe {
                KillTimer(self.hwnd_self, TIMER_BUSY_SPINNER);
            }
        }
    }

    fn set_secret_revealed(&mut self, reveal: bool) {
        self.secret_revealed = reveal;
        if self.ed_secret != 0 {
            let ch = if reveal {
                0
            } else {
                self.default_password_char
            };
            unsafe {
                SendMessageW(self.ed_secret, EM_SETPASSWORDCHAR, ch, 0);
                InvalidateRect(self.ed_secret, core::ptr::null(), 0);
            }
        }
    }

    fn refresh_fonts_if_locale_changed(&mut self) {
        let d = self.effective_dpi();
        if self.fonts.refresh_if_locale_changed(d) {
            for ch in [
                self.ed_name,
                self.ed_label,
                self.ed_host,
                self.ed_port,
                self.ed_user,
                self.ed_keypath,
                self.ed_secret,
                self.ed_hostkey_val,
                self.ed_path_or_root,
                self.ed_chunk_mib,
                self.ed_cache_mib,
                self.ed_concurrency,
            ] {
                if ch != 0 {
                    unsafe {
                        SendMessageW(ch, WM_SETFONT, self.fonts.body as usize, 1);
                    }
                }
            }
        }
    }

    fn compute_form_fingerprint(&self) -> String {
        format!(
            "b={}|d={}|mm={}|a={}|hk={}|am={}|amd={}|ro={}|fl={}|bo={}|dc={}|n={}|l={}|h={}|p={}|u={}|kp={}|s={}|hv={}|pr={}|ck={}|ca={}|co={}|es={}|ek={}|ecs={}|ert={}",
            self.sel_backend_idx,
            self.sel_drive_idx,
            self.sel_mount_mode_idx,
            self.sel_auth_idx,
            self.sel_hostkey_idx,
            u8::from(self.val_automount),
            self.val_automount_delay_secs,
            u8::from(self.val_readonly),
            u8::from(self.val_file_lock),
            u8::from(self.val_backend_opt),
            u8::from(self.val_use_disk_cache),
            get_control_text(self.ed_name).trim(),
            get_control_text(self.ed_label).trim(),
            get_control_text(self.ed_host).trim(),
            get_control_text(self.ed_port).trim(),
            get_control_text(self.ed_user).trim(),
            get_control_text(self.ed_keypath).trim(),
            get_control_text(self.ed_secret),
            get_control_text(self.ed_hostkey_val).trim(),
            get_control_text(self.ed_path_or_root).trim(),
            get_control_text(self.ed_chunk_mib).trim(),
            get_control_text(self.ed_cache_mib).trim(),
            get_control_text(self.ed_concurrency).trim(),
            self.editing_profile.encrypted_secret_hex,
            self.editing_profile.encrypted_inline_key_hex,
            self.editing_profile.encrypted_oauth_client_secret_hex,
            self.editing_profile.encrypted_oauth_refresh_token_hex,
        )
    }

    fn is_edit_form_dirty(&self) -> bool {
        matches!(self.view, ViewMode::EditProfile { .. })
            && self.compute_form_fingerprint() != self.initial_edit_fingerprint
    }

    fn try_leave_edit_profile(&mut self, hwnd: isize) -> bool {
        if self.is_edit_form_dirty()
            && !ask_yes_no(hwnd, t("modal.unsaved_body"), t("modal.unsaved_title"))
        {
            return false;
        }
        self.enter_dashboard();
        true
    }

    fn enter_dashboard(&mut self) {
        self.set_secret_revealed(false);
        self.view = ViewMode::Dashboard;
        self.hovered = None;
        self.pressed = None;
        self.dash_drag = None;
        let _ = self.dismiss_tooltip();
        self.rows = self.manager.snapshot();
        self.manager.trigger_mounted_volume_space_refresh_if_stale();
        let _ = self.sample_dashboard_transfer_rates();
        self.clamp_dash_scroll();
        self.sync_spinner_timer();
        self.sync_edit_controls();
        if self.hwnd_self != 0 {
            unsafe {
                SetFocus(self.hwnd_self);
            }
        }
    }

    fn current_backend(&self) -> ProfileBackendKind {
        index_to_backend_kind(self.sel_backend_idx)
    }

    fn set_banner(&mut self, kind: BannerKind, text: impl Into<String>, secs: u64) {
        self.banner = Some(InlineBanner {
            kind,
            text: text.into(),
            expires_at: Instant::now() + Duration::from_secs(secs),
        });
        self.clamp_dash_scroll();
        self.sync_spinner_timer();
        self.sync_edit_controls();
    }

    fn enter_edit_profile(&mut self, mut prof: DriveProfile, is_new: bool) {
        if is_new {
            let trimmed = prof.name.trim();
            if trimmed == t("common.default_drive_name")
                || trimmed == "새 원격 드라이브"
                || trimmed == "New Remote Drive"
                || trimmed == "新远程驱动器"
            {
                prof.name.clear();
            }
        }
        self.view = ViewMode::EditProfile { is_new };
        self.hovered = None;
        self.pressed = None;
        self.dash_drag = None;
        let _ = self.dismiss_tooltip();
        self.banner = None;
        self.advanced_open = false;
        self.load_profile_into_form(prof);
        self.sync_spinner_timer();
        unsafe {
            SetFocus(if is_new { self.ed_host } else { self.ed_name });
        }
    }

    fn current_editing_mount_state(&self) -> MountState {
        self.rows
            .iter()
            .find(|(p, _)| p.id == self.editing_profile.id)
            .map(|(_, st)| st.clone())
            .unwrap_or(MountState::Stopped)
    }

    fn load_profile_into_form(&mut self, prof: DriveProfile) {
        self.set_secret_revealed(false);
        set_control_text(self.ed_name, &prof.name);
        let display_vol_label = if prof.volume_label.trim().eq_ignore_ascii_case("VeloDrive") {
            ""
        } else {
            prof.volume_label.trim()
        };
        set_control_text(self.ed_label, display_vol_label);
        self.sel_backend_idx = backend_kind_to_index(prof.backend_kind);

        self.drive_choices = available_drive_letters(Some(&prof.drive_letter));
        self.sel_drive_idx = self
            .drive_choices
            .iter()
            .position(|d| d.eq_ignore_ascii_case(&prof.drive_letter))
            .unwrap_or(0);
        self.sel_mount_mode_idx = usize::from(prof.mount_mode == DriveMountMode::LocalDisk);

        self.val_automount = prof.auto_mount;
        self.val_automount_delay_secs = clamp_auto_mount_delay_secs(prof.auto_mount_delay_secs);
        self.val_readonly = prof.read_only;
        self.val_file_lock = prof.file_lock_enabled;
        self.val_use_disk_cache = prof.use_disk_cache;

        set_control_text(self.ed_chunk_mib, &prof.chunk_size_mib.to_string());
        set_control_text(self.ed_cache_mib, &prof.max_cache_mib.to_string());
        set_control_text(self.ed_concurrency, &prof.max_concurrent_reads.to_string());

        self.editing_profile = prof;
        self.populate_backend_fields();
        self.initial_edit_fingerprint = self.compute_form_fingerprint();
        self.sync_edit_controls();
    }

    fn apply_smart_address_if_needed(&mut self) -> bool {
        if !matches!(self.view, ViewMode::EditProfile { .. }) {
            return false;
        }
        let cur_kind = self.current_backend();
        if matches!(
            cur_kind,
            ProfileBackendKind::GoogleDrive
                | ProfileBackendKind::OneDrive
                | ProfileBackendKind::Dropbox
                | ProfileBackendKind::LocalFolder
        ) {
            return false;
        }

        let raw_host = get_control_text(self.ed_host);
        let Some(parsed) = parse_smart_address_for_backend(cur_kind, &raw_host) else {
            return false;
        };

        let saved_secret = get_control_text(self.ed_secret);
        if let Some(target_kind) = parsed.switch_backend.filter(|&k| k != cur_kind) {
            let mut snap = self.editing_profile.clone();
            self.capture_current_backend_fields_into(&mut snap);
            snap.backend_kind = target_kind;
            if let Some(ftp_sec) = parsed.switch_ftp_security {
                snap.ftp_security = ftp_sec;
                snap.ftp_port = if ftp_sec == FtpSecurityKind::ImplicitTls {
                    990
                } else {
                    21
                };
            }
            self.editing_profile = snap;
            self.sel_backend_idx = backend_kind_to_index(target_kind);
            self.populate_backend_fields();
            if !saved_secret.is_empty() && parsed.password.is_none() {
                set_control_text(self.ed_secret, &saved_secret);
            }
        } else if let Some(ftp_sec) = parsed.switch_ftp_security {
            if cur_kind == ProfileBackendKind::Ftp {
                self.sel_auth_idx = match ftp_sec {
                    FtpSecurityKind::ExplicitTls => 0,
                    FtpSecurityKind::ImplicitTls => 1,
                    FtpSecurityKind::Plain => 2,
                };
                if parsed.port.is_none() {
                    let cur_p = get_control_text(self.ed_port).trim().to_string();
                    if ftp_sec == FtpSecurityKind::ImplicitTls && (cur_p == "21" || cur_p.is_empty())
                    {
                        set_control_text(self.ed_port, "990");
                    } else if ftp_sec != FtpSecurityKind::ImplicitTls && cur_p == "990" {
                        set_control_text(self.ed_port, "21");
                    }
                }
            }
        }

        let eff_kind = self.current_backend();
        set_control_text(self.ed_host, &parsed.host_or_url);

        if let Some(port) = parsed.port {
            if matches!(
                eff_kind,
                ProfileBackendKind::Sftp
                    | ProfileBackendKind::Ftp
                    | ProfileBackendKind::Smb
                    | ProfileBackendKind::Nfs
            ) {
                set_control_text(self.ed_port, &port.to_string());
            }
        }
        if let Some(ref user) = parsed.username {
            if matches!(
                eff_kind,
                ProfileBackendKind::Sftp
                    | ProfileBackendKind::Ftp
                    | ProfileBackendKind::WebDav
                    | ProfileBackendKind::Smb
                    | ProfileBackendKind::HttpDir
            ) {
                set_control_text(self.ed_user, user);
            }
        }
        if let Some(ref pass) = parsed.password {
            if matches!(
                eff_kind,
                ProfileBackendKind::Sftp
                    | ProfileBackendKind::Ftp
                    | ProfileBackendKind::WebDav
                    | ProfileBackendKind::Smb
                    | ProfileBackendKind::HttpDir
                    | ProfileBackendKind::S3
            ) {
                set_control_text(self.ed_secret, pass);
            }
        }
        if let Some(ref share) = parsed.share {
            if eff_kind == ProfileBackendKind::Smb {
                set_control_text(self.ed_keypath, share);
            }
        }
        if let Some(ref domain) = parsed.domain {
            if eff_kind == ProfileBackendKind::Smb {
                set_control_text(self.ed_hostkey_val, domain);
            }
        }
        if let Some(ref rpath) = parsed.remote_path {
            set_control_text(self.ed_path_or_root, rpath);
        }

        self.update_cue_banners();
        self.sync_edit_controls();
        true
    }

    fn update_cue_banners(&self) {
        let kind = self.current_backend();
        let has_sec = self.editing_profile.has_saved_secret();
        set_edit_cue_banner(self.ed_name, t("hint.drive_name_auto"));
        set_edit_cue_banner(self.ed_label, t("hint.explorer_label"));
        set_edit_cue_banner(self.ed_path_or_root, "/");

        match kind {
            ProfileBackendKind::Sftp => {
                set_edit_cue_banner(self.ed_host, t("hint.sftp_host"));
                set_edit_cue_banner(self.ed_port, "22");
                set_edit_cue_banner(self.ed_user, t("hint.sftp_user"));
                set_edit_cue_banner(
                    self.ed_secret,
                    if self.sel_auth_idx == 0 {
                        if has_sec {
                            t("hint.keep_password")
                        } else {
                            t("hint.sftp_password")
                        }
                    } else if has_sec {
                        t("hint.keep_passphrase")
                    } else {
                        t("hint.key_passphrase")
                    },
                );
                set_edit_cue_banner(self.ed_keypath, t("hint.key_path"));
                set_edit_cue_banner(
                    self.ed_hostkey_val,
                    if self.sel_hostkey_idx == 2 {
                        t("hint.sha256_pin")
                    } else {
                        t("hint.known_hosts")
                    },
                );
            }
            ProfileBackendKind::Ftp => {
                set_edit_cue_banner(self.ed_host, t("hint.ftp_host"));
                set_edit_cue_banner(self.ed_port, "21");
                set_edit_cue_banner(self.ed_user, t("hint.ftp_user"));
                set_edit_cue_banner(
                    self.ed_secret,
                    if has_sec {
                        t("hint.keep_password")
                    } else {
                        t("hint.ftp_password")
                    },
                );
                set_edit_cue_banner(self.ed_hostkey_val, t("hint.tls_pin"));
            }
            ProfileBackendKind::WebDav => {
                set_edit_cue_banner(self.ed_host, t("hint.webdav_url"));
                set_edit_cue_banner(self.ed_user, t("hint.webdav_user"));
                set_edit_cue_banner(
                    self.ed_secret,
                    if has_sec {
                        t("hint.keep_password")
                    } else {
                        t("hint.webdav_password")
                    },
                );
                set_edit_cue_banner(self.ed_hostkey_val, t("hint.tls_pin"));
            }
            ProfileBackendKind::Smb => {
                set_edit_cue_banner(self.ed_host, t("hint.smb_host"));
                set_edit_cue_banner(self.ed_port, "445");
                set_edit_cue_banner(self.ed_keypath, t("hint.smb_share"));
                set_edit_cue_banner(self.ed_path_or_root, t("hint.subpath_root"));
                set_edit_cue_banner(self.ed_user, t("hint.smb_user"));
                set_edit_cue_banner(
                    self.ed_secret,
                    if has_sec {
                        t("hint.keep_password")
                    } else {
                        t("hint.smb_password")
                    },
                );
                set_edit_cue_banner(self.ed_hostkey_val, t("hint.smb_domain"));
            }
            ProfileBackendKind::Nfs => {
                set_edit_cue_banner(self.ed_host, t("hint.nfs_host"));
                set_edit_cue_banner(self.ed_port, "2049");
                set_edit_cue_banner(self.ed_path_or_root, t("hint.nfs_export"));
                set_edit_cue_banner(self.ed_user, t("hint.nfs_uid"));
                set_edit_cue_banner(self.ed_keypath, t("hint.nfs_gid"));
                set_edit_cue_banner(self.ed_hostkey_val, t("hint.nfs_mount_port"));
            }
            ProfileBackendKind::HttpDir => {
                set_edit_cue_banner(self.ed_host, t("hint.http_url"));
                set_edit_cue_banner(self.ed_user, t("hint.http_user"));
                set_edit_cue_banner(
                    self.ed_secret,
                    if has_sec {
                        t("hint.keep_password")
                    } else {
                        t("hint.http_password")
                    },
                );
                set_edit_cue_banner(self.ed_hostkey_val, t("hint.tls_pin"));
            }
            ProfileBackendKind::S3 => {
                set_edit_cue_banner(self.ed_host, t("hint.s3_endpoint"));
                set_edit_cue_banner(self.ed_port, t("hint.s3_region"));
                set_edit_cue_banner(self.ed_user, t("hint.s3_bucket"));
                set_edit_cue_banner(self.ed_keypath, "Access Key ID");
                set_edit_cue_banner(
                    self.ed_secret,
                    if has_sec {
                        t("hint.keep_secret_key")
                    } else {
                        "Secret Access Key"
                    },
                );
                set_edit_cue_banner(self.ed_hostkey_val, t("hint.tls_pin"));
            }
            ProfileBackendKind::GoogleDrive => {
                set_edit_cue_banner(self.ed_host, "Google OAuth Client ID");
                set_edit_cue_banner(self.ed_port, t("hint.gdrive_drive_id"));
                set_edit_cue_banner(self.ed_secret, t("hint.manual_access_token"));
            }
            ProfileBackendKind::OneDrive => {
                set_edit_cue_banner(self.ed_host, t("hint.onedrive_client_id"));
                set_edit_cue_banner(self.ed_secret, t("hint.manual_access_token"));
            }
            ProfileBackendKind::Dropbox => {
                set_edit_cue_banner(self.ed_host, t("hint.dropbox_client_id"));
                set_edit_cue_banner(self.ed_secret, t("hint.manual_access_token"));
            }
            ProfileBackendKind::LocalFolder => {
                set_edit_cue_banner(self.ed_path_or_root, t("hint.local_folder"));
            }
        }
    }

    fn populate_backend_fields(&mut self) {
        let p = &self.editing_profile;
        set_control_text(self.ed_secret, "");

        match p.backend_kind {
            ProfileBackendKind::Sftp => {
                set_control_text(self.ed_host, &p.sftp_host);
                set_control_text(self.ed_port, &p.sftp_port.to_string());
                set_control_text(self.ed_user, &p.sftp_user);
                self.sel_auth_idx = match p.sftp_auth_kind {
                    SftpAuthKind::Password => 0,
                    SftpAuthKind::PrivateKeyFile => 1,
                    SftpAuthKind::InlinePrivateKey => 2,
                };
                if p.sftp_auth_kind == SftpAuthKind::InlinePrivateKey {
                    set_control_text(
                        self.ed_keypath,
                        if p.has_saved_inline_key() {
                            t("hint.inline_key_saved")
                        } else {
                            t("hint.inline_key_empty")
                        },
                    );
                } else {
                    set_control_text(self.ed_keypath, &p.sftp_key_path);
                }
                self.sel_hostkey_idx = match p.host_key_mode {
                    HostKeyMode::TrustOnFirstUse => 0,
                    HostKeyMode::StrictKnownHosts => 1,
                    HostKeyMode::PinSha256 => 2,
                };
                set_control_text(self.ed_hostkey_val, &p.host_key_value);
                set_control_text(self.ed_path_or_root, &p.remote_root);
                self.val_backend_opt = p.sftp_low_spec_server;
            }
            ProfileBackendKind::Ftp => {
                set_control_text(self.ed_host, &p.ftp_host);
                set_control_text(self.ed_port, &p.ftp_port.max(1).to_string());
                set_control_text(self.ed_user, &p.ftp_user);
                set_control_text(self.ed_keypath, "");
                self.sel_auth_idx = match p.ftp_security {
                    FtpSecurityKind::ExplicitTls => 0,
                    FtpSecurityKind::ImplicitTls => 1,
                    FtpSecurityKind::Plain => 2,
                };
                self.sel_hostkey_idx = match p.tls_trust_mode {
                    TlsTrustKind::TrustOnFirstUse => 0,
                    TlsTrustKind::SystemRoots => 1,
                    TlsTrustKind::PinSha256 => 2,
                };
                set_control_text(self.ed_hostkey_val, &p.tls_pin_sha256);
                set_control_text(self.ed_path_or_root, &p.remote_root);
                self.val_backend_opt = p.ftp_force_cp949;
            }
            ProfileBackendKind::WebDav => {
                set_control_text(self.ed_host, &p.webdav_endpoint);
                set_control_text(self.ed_port, "");
                set_control_text(self.ed_user, &p.webdav_user);
                set_control_text(self.ed_keypath, "");
                self.sel_hostkey_idx = match p.tls_trust_mode {
                    TlsTrustKind::TrustOnFirstUse => 0,
                    TlsTrustKind::SystemRoots => 1,
                    TlsTrustKind::PinSha256 => 2,
                };
                set_control_text(self.ed_hostkey_val, &p.tls_pin_sha256);
                set_control_text(self.ed_path_or_root, &p.remote_root);
                self.val_backend_opt = p.webdav_disable_depth_infinity;
            }
            ProfileBackendKind::Smb => {
                set_control_text(self.ed_host, &p.smb_host);
                set_control_text(self.ed_port, &p.smb_port.max(1).to_string());
                set_control_text(self.ed_user, &p.smb_user);
                set_control_text(self.ed_keypath, &p.smb_share);
                set_control_text(self.ed_hostkey_val, &p.smb_domain);
                set_control_text(self.ed_path_or_root, &p.remote_root);
                self.val_backend_opt = false;
            }
            ProfileBackendKind::Nfs => {
                set_control_text(self.ed_host, &p.nfs_host);
                set_control_text(self.ed_port, &p.nfs_port.max(1).to_string());
                set_control_text(self.ed_user, &p.nfs_uid.to_string());
                set_control_text(self.ed_keypath, &p.nfs_gid.to_string());
                set_control_text(
                    self.ed_hostkey_val,
                    if p.nfs_mount_port == 0 {
                        String::new()
                    } else {
                        p.nfs_mount_port.to_string()
                    }
                    .as_str(),
                );
                set_control_text(self.ed_path_or_root, &p.remote_root);
                self.val_backend_opt = false;
            }
            ProfileBackendKind::HttpDir => {
                set_control_text(self.ed_host, &p.http_endpoint);
                set_control_text(self.ed_port, "");
                set_control_text(self.ed_user, &p.http_user);
                set_control_text(self.ed_keypath, "");
                self.sel_hostkey_idx = match p.tls_trust_mode {
                    TlsTrustKind::TrustOnFirstUse => 0,
                    TlsTrustKind::SystemRoots => 1,
                    TlsTrustKind::PinSha256 => 2,
                };
                set_control_text(self.ed_hostkey_val, &p.tls_pin_sha256);
                set_control_text(self.ed_path_or_root, &p.remote_root);
                self.val_readonly = true;
                self.val_backend_opt = false;
            }
            ProfileBackendKind::S3 => {
                set_control_text(self.ed_host, &p.s3_endpoint);
                set_control_text(
                    self.ed_port,
                    if p.s3_region.is_empty() {
                        "us-east-1"
                    } else {
                        &p.s3_region
                    },
                );
                set_control_text(self.ed_user, &p.s3_bucket);
                set_control_text(self.ed_keypath, &p.s3_access_key_id);
                self.sel_hostkey_idx = match p.tls_trust_mode {
                    TlsTrustKind::TrustOnFirstUse => 0,
                    TlsTrustKind::SystemRoots => 1,
                    TlsTrustKind::PinSha256 => 2,
                };
                set_control_text(self.ed_hostkey_val, &p.tls_pin_sha256);
                set_control_text(self.ed_path_or_root, &p.remote_root);
                self.val_backend_opt = p.s3_virtual_host_style;
            }
            ProfileBackendKind::GoogleDrive => {
                set_control_text(self.ed_host, &p.cloud_client_id);
                set_control_text(self.ed_port, &p.cloud_drive_id);
                set_control_text(self.ed_user, "");
                set_control_text(
                    self.ed_keypath,
                    if p.has_saved_oauth_client_secret() {
                        t("hint.client_secret_saved")
                    } else {
                        t("hint.client_secret_gdrive_empty")
                    },
                );
                set_control_text(
                    self.ed_hostkey_val,
                    if p.has_saved_oauth_refresh_token() {
                        t("hint.oauth_ready")
                    } else {
                        t("hint.oauth_not_signed_in")
                    },
                );
                set_control_text(self.ed_path_or_root, &p.remote_root);
                self.val_backend_opt = false;
            }
            ProfileBackendKind::OneDrive | ProfileBackendKind::Dropbox => {
                set_control_text(self.ed_host, &p.cloud_client_id);
                set_control_text(self.ed_port, "");
                set_control_text(self.ed_user, "");
                set_control_text(
                    self.ed_keypath,
                    if p.has_saved_oauth_client_secret() {
                        t("hint.client_secret_saved")
                    } else {
                        t("hint.client_secret_onedrive_empty")
                    },
                );
                set_control_text(
                    self.ed_hostkey_val,
                    if p.has_saved_oauth_refresh_token() {
                        t("hint.oauth_ready")
                    } else {
                        t("hint.oauth_not_signed_in")
                    },
                );
                set_control_text(self.ed_path_or_root, &p.remote_root);
                self.val_backend_opt = false;
            }
            ProfileBackendKind::LocalFolder => {
                set_control_text(self.ed_host, "");
                set_control_text(self.ed_port, "");
                set_control_text(self.ed_user, "");
                set_control_text(self.ed_keypath, "");
                set_control_text(self.ed_hostkey_val, "");
                set_control_text(self.ed_path_or_root, &p.local_backing_path);
                self.val_backend_opt = p.local_staged_mode;
            }
        }
        self.update_cue_banners();
    }

    fn capture_current_backend_fields_into(&self, p: &mut DriveProfile) {
        let raw_path_val = get_control_text(self.ed_path_or_root);
        let cleaned_path = clean_user_path(&raw_path_val).to_string();

        match p.backend_kind {
            ProfileBackendKind::Sftp => {
                p.sftp_host = get_control_text(self.ed_host).trim().to_string();
                p.sftp_port = get_control_text(self.ed_port)
                    .trim()
                    .parse::<u16>()
                    .unwrap_or(22);
                p.sftp_user = get_control_text(self.ed_user).trim().to_string();
                p.sftp_auth_kind = match self.sel_auth_idx {
                    0 => SftpAuthKind::Password,
                    1 => SftpAuthKind::PrivateKeyFile,
                    _ => SftpAuthKind::InlinePrivateKey,
                };
                if p.sftp_auth_kind != SftpAuthKind::InlinePrivateKey {
                    let raw_kp = get_control_text(self.ed_keypath);
                    let cleaned_kp = clean_user_path(&raw_kp);
                    if !cleaned_kp.starts_with('[') {
                        p.sftp_key_path = cleaned_kp.to_string();
                    }
                }
                p.host_key_mode = match self.sel_hostkey_idx {
                    1 => HostKeyMode::StrictKnownHosts,
                    2 => HostKeyMode::PinSha256,
                    _ => HostKeyMode::TrustOnFirstUse,
                };
                let raw_hk = get_control_text(self.ed_hostkey_val);
                p.host_key_value = clean_user_path(&raw_hk).to_string();
                p.remote_root = if cleaned_path.is_empty() {
                    String::from("/")
                } else {
                    cleaned_path
                };
                p.sftp_low_spec_server = self.val_backend_opt;
            }
            ProfileBackendKind::Ftp => {
                p.ftp_host = get_control_text(self.ed_host).trim().to_string();
                p.ftp_security = match self.sel_auth_idx {
                    1 => FtpSecurityKind::ImplicitTls,
                    2 => FtpSecurityKind::Plain,
                    _ => FtpSecurityKind::ExplicitTls,
                };
                let default_p = if p.ftp_security == FtpSecurityKind::ImplicitTls {
                    990
                } else {
                    21
                };
                p.ftp_port = get_control_text(self.ed_port)
                    .trim()
                    .parse::<u16>()
                    .unwrap_or(default_p);
                p.ftp_user = get_control_text(self.ed_user).trim().to_string();
                p.tls_trust_mode = match self.sel_hostkey_idx {
                    1 => TlsTrustKind::SystemRoots,
                    2 => TlsTrustKind::PinSha256,
                    _ => TlsTrustKind::TrustOnFirstUse,
                };
                p.tls_pin_sha256 = get_control_text(self.ed_hostkey_val).trim().to_string();
                p.remote_root = if cleaned_path.is_empty() {
                    String::from("/")
                } else {
                    cleaned_path
                };
                p.ftp_force_cp949 = self.val_backend_opt;
            }
            ProfileBackendKind::WebDav => {
                p.webdav_endpoint = get_control_text(self.ed_host).trim().to_string();
                p.webdav_user = get_control_text(self.ed_user).trim().to_string();
                p.tls_trust_mode = match self.sel_hostkey_idx {
                    1 => TlsTrustKind::SystemRoots,
                    2 => TlsTrustKind::PinSha256,
                    _ => TlsTrustKind::TrustOnFirstUse,
                };
                p.tls_pin_sha256 = get_control_text(self.ed_hostkey_val).trim().to_string();
                p.remote_root = if cleaned_path.is_empty() {
                    String::from("/")
                } else {
                    cleaned_path
                };
                p.webdav_disable_depth_infinity = self.val_backend_opt;
            }
            ProfileBackendKind::Smb => {
                p.smb_host = get_control_text(self.ed_host).trim().to_string();
                p.smb_port = get_control_text(self.ed_port)
                    .trim()
                    .parse::<u16>()
                    .unwrap_or(445);
                p.smb_share = get_control_text(self.ed_keypath)
                    .trim()
                    .trim_matches(|c| c == '/' || c == '\\')
                    .to_string();
                p.smb_user = get_control_text(self.ed_user).trim().to_string();
                p.smb_domain = get_control_text(self.ed_hostkey_val).trim().to_string();
                p.remote_root = if cleaned_path.is_empty() {
                    String::from("/")
                } else {
                    cleaned_path
                };
            }
            ProfileBackendKind::Nfs => {
                p.nfs_host = get_control_text(self.ed_host).trim().to_string();
                p.nfs_port = get_control_text(self.ed_port)
                    .trim()
                    .parse::<u16>()
                    .unwrap_or(2049);
                p.nfs_uid = get_control_text(self.ed_user)
                    .trim()
                    .parse::<u32>()
                    .unwrap_or(1000);
                p.nfs_gid = get_control_text(self.ed_keypath)
                    .trim()
                    .parse::<u32>()
                    .unwrap_or(1000);
                p.nfs_mount_port = get_control_text(self.ed_hostkey_val)
                    .trim()
                    .parse::<u16>()
                    .unwrap_or(0);
                p.remote_root = if cleaned_path.is_empty() {
                    String::from("/")
                } else {
                    cleaned_path
                };
            }
            ProfileBackendKind::HttpDir => {
                p.http_endpoint = get_control_text(self.ed_host).trim().to_string();
                p.http_user = get_control_text(self.ed_user).trim().to_string();
                p.tls_trust_mode = match self.sel_hostkey_idx {
                    1 => TlsTrustKind::SystemRoots,
                    2 => TlsTrustKind::PinSha256,
                    _ => TlsTrustKind::TrustOnFirstUse,
                };
                p.tls_pin_sha256 = get_control_text(self.ed_hostkey_val).trim().to_string();
                p.remote_root = if cleaned_path.is_empty() {
                    String::from("/")
                } else {
                    cleaned_path
                };
                p.read_only = true;
            }
            ProfileBackendKind::S3 => {
                p.s3_endpoint = get_control_text(self.ed_host).trim().to_string();
                let reg = get_control_text(self.ed_port).trim().to_string();
                p.s3_region = if reg.is_empty() {
                    String::from("us-east-1")
                } else {
                    reg
                };
                p.s3_bucket = get_control_text(self.ed_user).trim().to_string();
                p.s3_access_key_id = get_control_text(self.ed_keypath).trim().to_string();
                p.tls_trust_mode = match self.sel_hostkey_idx {
                    1 => TlsTrustKind::SystemRoots,
                    2 => TlsTrustKind::PinSha256,
                    _ => TlsTrustKind::TrustOnFirstUse,
                };
                p.tls_pin_sha256 = get_control_text(self.ed_hostkey_val).trim().to_string();
                p.remote_root = if cleaned_path.is_empty() {
                    String::from("/")
                } else {
                    cleaned_path
                };
                p.s3_virtual_host_style = self.val_backend_opt;
            }
            ProfileBackendKind::GoogleDrive => {
                p.cloud_client_id = get_control_text(self.ed_host).trim().to_string();
                p.cloud_drive_id = get_control_text(self.ed_port).trim().to_string();
                p.remote_root = if cleaned_path.is_empty() {
                    String::from("/")
                } else {
                    cleaned_path
                };
            }
            ProfileBackendKind::OneDrive | ProfileBackendKind::Dropbox => {
                p.cloud_client_id = get_control_text(self.ed_host).trim().to_string();
                p.remote_root = if cleaned_path.is_empty() {
                    String::from("/")
                } else {
                    cleaned_path
                };
            }
            ProfileBackendKind::LocalFolder => {
                p.local_backing_path = cleaned_path;
                p.local_staged_mode = self.val_backend_opt;
            }
        }
    }

    // ─── View 1 Layout: Main Drive List Dashboard ─────────────────────────

    fn compute_dashboard_layout(&self) -> DashLayoutPlan {
        let d = self.effective_dpi();
        let extra_h = self.extra_height_px();
        let rc_caption_min = rect_dpi(688, 0, 46, TITLEBAR_H, d);
        let rc_caption_close = rect_dpi(734, 0, 46, TITLEBAR_H, d);
        let rc_btn_add = rect_dpi(270, 7, 124, 28, d);
        let rc_btn_tools = rect_dpi(400, 7, 82, 28, d);
        let rc_btn_feedback = rect_dpi(486, 7, 98, 28, d);
        let rc_btn_about = rect_dpi(588, 7, 84, 28, d);

        let (rc_banner, list_top_l) = if self.banner.is_some() {
            (
                Some((rect_dpi(22, 50, 736, 30, d), rect_dpi(728, 53, 24, 24, d))),
                88,
            )
        } else {
            (None, 54)
        };

        let mut rc_list_clip = rect_dpi(18, list_top_l, 756, 540 - list_top_l, d);
        rc_list_clip.bottom += extra_h;

        let rc_empty_add = if self.rows.is_empty() {
            Some(offset_rect_y(rect_dpi(288, 294, 204, 36, d), extra_h / 2))
        } else {
            None
        };

        let view_h_px = (rc_list_clip.bottom - rc_list_clip.top).max(1);
        let content_h_logical = if self.rows.is_empty() {
            0
        } else {
            4 + (self.rows.len() as i32) * 80
        };
        let content_h_px = scale_dpi(content_h_logical, d);
        let max_scroll_px = (content_h_px - view_h_px).max(0);
        let max_scroll_logical = if max_scroll_px <= 0 {
            0
        } else {
            ((max_scroll_px as i64 * 96 + (d.max(1) as i64 - 1)) / (d.max(1) as i64)) as i32
        };
        let eff_scroll = self.dash_scroll.clamp(0, max_scroll_logical);

        let mut rows = Vec::with_capacity(self.rows.len());
        for idx in 0..self.rows.len() {
            let ly = list_top_l + 2 + (idx as i32) * 80 - eff_scroll;
            rows.push(DashRowLayout {
                idx,
                card_rc: rect_dpi(22, ly, 736, 72, d),
                vol_widget_rc: rect_dpi(344, ly + 10, 144, 52, d),
                btn_mount: rect_dpi(500, ly + 19, 112, 34, d),
                btn_explore: rect_dpi(620, ly + 19, 36, 34, d),
                btn_edit: rect_dpi(662, ly + 19, 36, 34, d),
                btn_delete: rect_dpi(704, ly + 19, 36, 34, d),
            });
        }

        let rc_scroll_track = RECT {
            left: scale_dpi(762, d),
            top: rc_list_clip.top + scale_dpi(4, d),
            right: scale_dpi(772, d),
            bottom: (rc_list_clip.bottom - scale_dpi(4, d))
                .max(rc_list_clip.top + scale_dpi(24, d)),
        };
        let rc_scroll_thumb = if max_scroll_logical > 0 {
            let view_logical = (content_h_logical - max_scroll_logical).max(1);
            compute_scrollbar_thumb_rect(
                rc_scroll_track,
                content_h_logical,
                view_logical,
                eff_scroll,
                scale_dpi(30, d),
            )
        } else {
            None
        };

        let rc_bottom_bar = offset_rect_y(rect_dpi(22, 548, 736, 46, d), extra_h);
        let rc_toggle_startup = offset_rect_y(rect_dpi(212, 561, 40, 20, d), extra_h);
        let rc_notif_label = offset_rect_y(rect_dpi(282, 548, 142, 46, d), extra_h);
        let rc_toggle_notifs = offset_rect_y(rect_dpi(428, 561, 50, 20, d), extra_h);
        let rc_winfsp_btn = if self.winfsp_missing {
            Some(offset_rect_y(rect_dpi(504, 557, 116, 28, d), extra_h))
        } else {
            None
        };
        let rc_lang_dropdown = offset_rect_y(rect_dpi(628, 557, 118, 28, d), extra_h);

        DashLayoutPlan {
            rc_caption_min,
            rc_caption_close,
            rc_btn_add,
            rc_btn_tools,
            rc_btn_feedback,
            rc_btn_about,
            rc_banner,
            rc_list_clip,
            rc_empty_add,
            rows,
            rc_scroll_track,
            rc_scroll_thumb,
            max_scroll_logical,
            rc_bottom_bar,
            rc_toggle_startup,
            rc_notif_label,
            rc_toggle_notifs,
            rc_winfsp_btn,
            rc_lang_dropdown,
        }
    }

    // ─── View 2 Layout: Strictly Aligned Win11 Settings Editor ────────────

    fn compute_edit_layout(&self, is_new: bool) -> EditLayoutPlan {
        let d = self.effective_dpi();
        let kind = self.current_backend();
        let is_pin = self.sel_hostkey_idx == 2;
        let mount_st = self.current_editing_mount_state();
        let is_mounted = matches!(mount_st, MountState::Mounted { .. });
        let is_busy_mount = matches!(mount_st, MountState::Connecting | MountState::Unmounting);

        let rc_caption_min = rect_dpi(688, 0, 46, TITLEBAR_H, d);
        let rc_caption_close = rect_dpi(734, 0, 46, TITLEBAR_H, d);
        let rc_back = rect_dpi(44, 7, 94, 28, d);
        let rc_test_conn = rect_dpi(
            if is_new { 526 } else { 428 },
            7,
            144,
            28,
            d,
        );
        let rc_duplicate = if is_new {
            None
        } else {
            Some(rect_dpi(576, 7, 96, 28, d))
        };

        let (rc_banner, mut cur_y) = if self.banner.is_some() {
            (
                Some((rect_dpi(22, 48, 736, 28, d), rect_dpi(728, 50, 24, 24, d))),
                82,
            )
        } else {
            (None, 52)
        };

        let all_edit_hwnds = [
            self.ed_name,
            self.ed_label,
            self.ed_host,
            self.ed_port,
            self.ed_user,
            self.ed_keypath,
            self.ed_secret,
            self.ed_hostkey_val,
            self.ed_path_or_root,
            self.ed_chunk_mib,
            self.ed_cache_mib,
            self.ed_concurrency,
        ];
        let mut edits: Vec<EditBoxSpec> = all_edit_hwnds
            .into_iter()
            .map(|h| EditBoxSpec {
                hwnd: h,
                box_rc: RECT::default(),
                visible: false,
                read_only: false,
            })
            .collect();

        let mut set_edit = |target: isize, lx: i32, ly: i32, lw: i32, lh: i32, ro: bool| {
            if let Some(slot) = edits.iter_mut().find(|e| e.hwnd == target) {
                slot.box_rc = rect_dpi(lx, ly, lw, lh, d);
                slot.visible = true;
                slot.read_only = ro;
            }
        };

        let mut row_labels = Vec::new();
        let mut dividers = Vec::new();
        let mut dropdowns = Vec::new();
        let mut buttons = Vec::new();

        // Strict Win11 SettingsCard row helper:
        // Left label column: x = 40..192 (w = 152)
        // Right control column: x = 200..740 (w = 540)
        const ROW_H: i32 = 38;
        let card1_top = cur_y;
        let mut add_row = |title: &'static str, first: bool, y: &mut i32| -> i32 {
            if !first {
                dividers.push(CardDivider {
                    x1: scale_dpi(36, d),
                    x2: scale_dpi(744, d),
                    y: scale_dpi(*y, d),
                });
            }
            let ry = *y;
            row_labels.push(RowLabel {
                text: title,
                rc: rect_dpi(40, ry, 152, ROW_H, d),
            });
            *y += ROW_H;
            ry + 5
        };

        // Row 1: Service Type + Standard mDNS LAN Discovery Button
        let backends = backend_items();
        let cy = add_row(t("edit.row.service"), true, &mut cur_y);
        dropdowns.push(DropdownSpec {
            spot: HotSpot::DropBackend,
            value_text: String::from(backends[self.sel_backend_idx.min(backends.len() - 1)]),
            box_rc: rect_dpi(200, cy, 428, 28, d),
        });
        buttons.push(ActionBtnSpec {
            spot: HotSpot::BtnDiscoverLan,
            icon: ICON_GLOBE,
            label: String::from(if self.mdns_busy {
                t("edit.btn.discover_lan_busy")
            } else {
                t("edit.btn.discover_lan")
            }),
            style: ButtonStyle::Secondary,
            rc: rect_dpi(636, cy, 104, 28, d),
            enabled: !self.mdns_busy,
            bold: false,
        });

        // Row 2: Drive Letter, Mount Mode (Network Drive / Local Disk), & Profile Name
        let cy = add_row(t("edit.row.drive_name"), false, &mut cur_y);
        let cur_drv = self
            .drive_choices
            .get(self.sel_drive_idx)
            .map(|s| {
                if s == "*" {
                    String::from(t("common.drive_auto_short"))
                } else {
                    s.clone()
                }
            })
            .unwrap_or_else(|| String::from(t("common.drive_auto_short")));
        dropdowns.push(DropdownSpec {
            spot: HotSpot::DropDrive,
            value_text: cur_drv,
            box_rc: rect_dpi(200, cy, 92, 28, d),
        });
        let cur_mount_mode = if self.sel_mount_mode_idx == 1 {
            t("mount_mode.local_disk")
        } else {
            t("mount_mode.network")
        };
        dropdowns.push(DropdownSpec {
            spot: HotSpot::DropMountMode,
            value_text: String::from(cur_mount_mode),
            box_rc: rect_dpi(300, cy, 154, 28, d),
        });
        set_edit(self.ed_name, 462, cy, 278, 28, false);

        // Backend-specific rows (all strictly x = 200..740!)
        let push_remote_browse_btn = |buttons: &mut Vec<ActionBtnSpec>, cy: i32| {
            buttons.push(ActionBtnSpec {
                spot: HotSpot::BtnBrowseRoot,
                icon: "",
                label: String::from(t("edit.btn.browse_remote")),
                style: ButtonStyle::Secondary,
                rc: rect_dpi(644, cy, 96, 28, d),
                enabled: true,
                bold: false,
            });
        };

        match kind {
            ProfileBackendKind::Sftp => {
                let cy = add_row(t("edit.row.host_port"), false, &mut cur_y);
                set_edit(self.ed_host, 200, cy, 444, 28, false);
                set_edit(self.ed_port, 654, cy, 86, 28, false);

                let cy = add_row(t("edit.row.remote_root"), false, &mut cur_y);
                set_edit(self.ed_path_or_root, 200, cy, 436, 28, false);
                push_remote_browse_btn(&mut buttons, cy);

                let auths = auth_items();
                let cy = add_row(t("edit.row.auth_method"), false, &mut cur_y);
                dropdowns.push(DropdownSpec {
                    spot: HotSpot::DropAuth,
                    value_text: String::from(auths[self.sel_auth_idx.min(2)]),
                    box_rc: rect_dpi(200, cy, 540, 28, d),
                });

                let cred_lbl = if self.sel_auth_idx == 0 {
                    t("edit.row.user_password")
                } else {
                    t("edit.row.user_passphrase")
                };
                let cy = add_row(cred_lbl, false, &mut cur_y);
                set_edit(self.ed_user, 200, cy, 264, 28, false);
                set_edit(self.ed_secret, 474, cy, 266, 28, false);

                if self.sel_auth_idx != 0 {
                    let is_inline = self.sel_auth_idx == 2;
                    let cy = add_row(t("edit.row.ssh_key"), false, &mut cur_y);
                    set_edit(self.ed_keypath, 200, cy, 436, 28, is_inline);
                    buttons.push(ActionBtnSpec {
                        spot: HotSpot::BtnBrowseKey,
                        icon: "",
                        label: String::from(if is_inline {
                            t("common.enter_key")
                        } else {
                            t("common.browse")
                        }),
                        style: ButtonStyle::Secondary,
                        rc: rect_dpi(644, cy, 96, 28, d),
                        enabled: true,
                        bold: false,
                    });
                }
            }
            ProfileBackendKind::Ftp => {
                let cy = add_row(t("edit.row.host_port"), false, &mut cur_y);
                set_edit(self.ed_host, 200, cy, 444, 28, false);
                set_edit(self.ed_port, 654, cy, 86, 28, false);

                let secs = ftp_security_items();
                let cy = add_row(t("edit.row.ftp_security"), false, &mut cur_y);
                dropdowns.push(DropdownSpec {
                    spot: HotSpot::DropAuth,
                    value_text: String::from(secs[self.sel_auth_idx.min(2)]),
                    box_rc: rect_dpi(200, cy, 540, 28, d),
                });

                let cy = add_row(t("edit.row.remote_root"), false, &mut cur_y);
                set_edit(self.ed_path_or_root, 200, cy, 436, 28, false);
                push_remote_browse_btn(&mut buttons, cy);

                let cy = add_row(t("edit.row.user_password"), false, &mut cur_y);
                set_edit(self.ed_user, 200, cy, 264, 28, false);
                set_edit(self.ed_secret, 474, cy, 266, 28, false);
            }
            ProfileBackendKind::WebDav => {
                let cy = add_row(t("edit.row.webdav_url"), false, &mut cur_y);
                set_edit(self.ed_host, 200, cy, 540, 28, false);

                let cy = add_row(t("edit.row.remote_root"), false, &mut cur_y);
                set_edit(self.ed_path_or_root, 200, cy, 436, 28, false);
                push_remote_browse_btn(&mut buttons, cy);

                let cy = add_row(t("edit.row.user_password"), false, &mut cur_y);
                set_edit(self.ed_user, 200, cy, 264, 28, false);
                set_edit(self.ed_secret, 474, cy, 266, 28, false);
            }
            ProfileBackendKind::Smb => {
                let cy = add_row(t("edit.row.host_port"), false, &mut cur_y);
                set_edit(self.ed_host, 200, cy, 444, 28, false);
                set_edit(self.ed_port, 654, cy, 86, 28, false);

                let cy = add_row(t("edit.row.smb_share_path"), false, &mut cur_y);
                set_edit(self.ed_keypath, 200, cy, 214, 28, false);
                set_edit(self.ed_path_or_root, 422, cy, 214, 28, false);
                push_remote_browse_btn(&mut buttons, cy);

                let cy = add_row(t("edit.row.user_password"), false, &mut cur_y);
                set_edit(self.ed_user, 200, cy, 264, 28, false);
                set_edit(self.ed_secret, 474, cy, 266, 28, false);
            }
            ProfileBackendKind::Nfs => {
                let cy = add_row(t("edit.row.nfs_host_port"), false, &mut cur_y);
                set_edit(self.ed_host, 200, cy, 444, 28, false);
                set_edit(self.ed_port, 654, cy, 86, 28, false);

                let cy = add_row(t("edit.row.nfs_export"), false, &mut cur_y);
                set_edit(self.ed_path_or_root, 200, cy, 436, 28, false);
                push_remote_browse_btn(&mut buttons, cy);

                let cy = add_row(t("edit.row.nfs_uid_gid"), false, &mut cur_y);
                set_edit(self.ed_user, 200, cy, 264, 28, false);
                set_edit(self.ed_keypath, 474, cy, 266, 28, false);
            }
            ProfileBackendKind::HttpDir => {
                let cy = add_row(t("edit.row.http_url"), false, &mut cur_y);
                set_edit(self.ed_host, 200, cy, 540, 28, false);

                let cy = add_row(t("edit.row.http_subpath"), false, &mut cur_y);
                set_edit(self.ed_path_or_root, 200, cy, 436, 28, false);
                push_remote_browse_btn(&mut buttons, cy);

                let cy = add_row(t("edit.row.http_auth"), false, &mut cur_y);
                set_edit(self.ed_user, 200, cy, 264, 28, false);
                set_edit(self.ed_secret, 474, cy, 266, 28, false);
            }
            ProfileBackendKind::S3 => {
                let cy = add_row(t("edit.row.s3_endpoint_region"), false, &mut cur_y);
                set_edit(self.ed_host, 200, cy, 412, 28, false);
                set_edit(self.ed_port, 622, cy, 118, 28, false);

                let cy = add_row(t("edit.row.s3_bucket_path"), false, &mut cur_y);
                set_edit(self.ed_user, 200, cy, 214, 28, false);
                set_edit(self.ed_path_or_root, 422, cy, 214, 28, false);
                push_remote_browse_btn(&mut buttons, cy);

                let cy = add_row(t("edit.row.s3_keys"), false, &mut cur_y);
                set_edit(self.ed_keypath, 200, cy, 264, 28, false);
                set_edit(self.ed_secret, 474, cy, 266, 28, false);
            }
            ProfileBackendKind::GoogleDrive => {
                let cy = add_row(t("edit.row.oauth_client"), false, &mut cur_y);
                set_edit(self.ed_host, 200, cy, 354, 28, false);
                set_edit(self.ed_port, 564, cy, 176, 28, false);

                let cy = add_row(t("edit.row.oauth_secret"), false, &mut cur_y);
                buttons.push(ActionBtnSpec {
                    spot: HotSpot::BtnOAuthImportJson,
                    icon: "",
                    label: String::from(t("edit.btn.import_google_json")),
                    style: ButtonStyle::Secondary,
                    rc: rect_dpi(200, cy, 148, 28, d),
                    enabled: true,
                    bold: true,
                });
                buttons.push(ActionBtnSpec {
                    spot: HotSpot::BtnOAuthConsole,
                    icon: "",
                    label: String::from(t("edit.btn.google_console")),
                    style: ButtonStyle::Secondary,
                    rc: rect_dpi(354, cy, 108, 28, d),
                    enabled: true,
                    bold: false,
                });
                set_edit(self.ed_keypath, 470, cy, 188, 28, true);
                buttons.push(ActionBtnSpec {
                    spot: HotSpot::BtnBrowseKey,
                    icon: "",
                    label: String::from(t("common.manual_input")),
                    style: ButtonStyle::Secondary,
                    rc: rect_dpi(664, cy, 76, 28, d),
                    enabled: true,
                    bold: false,
                });

                let cy = add_row(t("edit.row.browser_auth"), false, &mut cur_y);
                buttons.push(ActionBtnSpec {
                    spot: HotSpot::BtnOAuthLogin,
                    icon: ICON_CLOUD,
                    label: String::from(if self.oauth_cancel.is_some() {
                        t("edit.btn.oauth_cancel")
                    } else {
                        t("edit.btn.oauth_google")
                    }),
                    style: ButtonStyle::Accent,
                    rc: rect_dpi(200, cy, 248, 28, d),
                    enabled: true,
                    bold: true,
                });
                set_edit(self.ed_hostkey_val, 458, cy, 282, 28, true);

                let cy = add_row(t("edit.row.drive_start_path"), false, &mut cur_y);
                set_edit(self.ed_path_or_root, 200, cy, 436, 28, false);
                push_remote_browse_btn(&mut buttons, cy);
            }
            ProfileBackendKind::OneDrive => {
                let cy = add_row("OAuth Client ID", false, &mut cur_y);
                set_edit(self.ed_host, 200, cy, 540, 28, false);

                let cy = add_row(t("edit.row.onedrive_client"), false, &mut cur_y);
                buttons.push(ActionBtnSpec {
                    spot: HotSpot::BtnOAuthConsole,
                    icon: "",
                    label: String::from(t("edit.btn.azure_portal")),
                    style: ButtonStyle::Secondary,
                    rc: rect_dpi(200, cy, 148, 28, d),
                    enabled: true,
                    bold: false,
                });
                set_edit(self.ed_keypath, 356, cy, 300, 28, true);
                buttons.push(ActionBtnSpec {
                    spot: HotSpot::BtnBrowseKey,
                    icon: "",
                    label: String::from(t("common.optional_input")),
                    style: ButtonStyle::Secondary,
                    rc: rect_dpi(664, cy, 76, 28, d),
                    enabled: true,
                    bold: false,
                });

                let cy = add_row(t("edit.row.browser_auth"), false, &mut cur_y);
                buttons.push(ActionBtnSpec {
                    spot: HotSpot::BtnOAuthLogin,
                    icon: ICON_CLOUD,
                    label: String::from(if self.oauth_cancel.is_some() {
                        t("edit.btn.oauth_cancel")
                    } else {
                        t("edit.btn.oauth_onedrive")
                    }),
                    style: ButtonStyle::Accent,
                    rc: rect_dpi(200, cy, 248, 28, d),
                    enabled: true,
                    bold: true,
                });
                set_edit(self.ed_hostkey_val, 458, cy, 282, 28, true);

                let cy = add_row(t("edit.row.drive_start_path"), false, &mut cur_y);
                set_edit(self.ed_path_or_root, 200, cy, 436, 28, false);
                push_remote_browse_btn(&mut buttons, cy);
            }
            ProfileBackendKind::Dropbox => {
                let cy = add_row(t("edit.row.dropbox_app_key"), false, &mut cur_y);
                set_edit(self.ed_host, 200, cy, 540, 28, false);

                let cy = add_row(t("edit.row.onedrive_client"), false, &mut cur_y);
                buttons.push(ActionBtnSpec {
                    spot: HotSpot::BtnOAuthConsole,
                    icon: "",
                    label: String::from(t("edit.btn.dropbox_console")),
                    style: ButtonStyle::Secondary,
                    rc: rect_dpi(200, cy, 148, 28, d),
                    enabled: true,
                    bold: false,
                });
                set_edit(self.ed_keypath, 356, cy, 300, 28, true);
                buttons.push(ActionBtnSpec {
                    spot: HotSpot::BtnBrowseKey,
                    icon: "",
                    label: String::from(t("common.optional_input")),
                    style: ButtonStyle::Secondary,
                    rc: rect_dpi(664, cy, 76, 28, d),
                    enabled: true,
                    bold: false,
                });

                let cy = add_row(t("edit.row.browser_auth"), false, &mut cur_y);
                buttons.push(ActionBtnSpec {
                    spot: HotSpot::BtnOAuthLogin,
                    icon: ICON_CLOUD,
                    label: String::from(if self.oauth_cancel.is_some() {
                        t("edit.btn.oauth_cancel")
                    } else {
                        t("edit.btn.oauth_dropbox")
                    }),
                    style: ButtonStyle::Accent,
                    rc: rect_dpi(200, cy, 248, 28, d),
                    enabled: true,
                    bold: true,
                });
                set_edit(self.ed_hostkey_val, 458, cy, 282, 28, true);

                let cy = add_row(t("edit.row.drive_start_path"), false, &mut cur_y);
                set_edit(self.ed_path_or_root, 200, cy, 436, 28, false);
                push_remote_browse_btn(&mut buttons, cy);
            }
            ProfileBackendKind::LocalFolder => {
                let cy = add_row(t("edit.row.local_folder"), false, &mut cur_y);
                set_edit(self.ed_path_or_root, 200, cy, 436, 28, false);
                buttons.push(ActionBtnSpec {
                    spot: HotSpot::BtnBrowseRoot,
                    icon: "",
                    label: String::from(t("common.browse_folder")),
                    style: ButtonStyle::Secondary,
                    rc: rect_dpi(644, cy, 96, 28, d),
                    enabled: true,
                    bold: false,
                });
            }
        }

        let rc_conn_card = rect_dpi(22, card1_top, 736, cur_y - card1_top, d);

        // Card 2: Mount Options (Auto-mount [+ inline delay chip] | Read-only protection | Shared file lock)
        cur_y += 8;
        let rc_opts_card = rect_dpi(22, cur_y, 736, 42, d);
        let rc_toggle_automount = rect_dpi(198, cur_y + 11, 40, 20, d);
        if self.val_automount {
            dropdowns.push(DropdownSpec {
                spot: HotSpot::DropAutoMountDelay,
                value_text: format_delay_chip(self.val_automount_delay_secs),
                box_rc: rect_dpi(246, cur_y + 8, 78, 26, d),
            });
        }
        let rc_toggle_readonly = rect_dpi(494, cur_y + 11, 40, 20, d);
        let rc_help_filelock = rect_dpi(674, cur_y + 9, 24, 24, d);
        let rc_toggle_filelock = rect_dpi(704, cur_y + 11, 40, 20, d);
        cur_y += 50;

        // Card 3: Collapsible Advanced Expander
        let adv_top = cur_y;
        let rc_adv_header = rect_dpi(22, adv_top, 736, 38, d);
        let mut adv_opt_switch = None;
        let mut adv_disk_cache_toggle = None;
        let mut adv_inline_tags = Vec::new();
        cur_y += 38;

        if self.advanced_open {
            // Optional Backend Security Row
            match kind {
                ProfileBackendKind::Sftp => {
                    let hk_list = hostkey_items();
                    let cy = add_row(t("edit.adv.row.host_key"), false, &mut cur_y);
                    dropdowns.push(DropdownSpec {
                        spot: HotSpot::DropHostKey,
                        value_text: String::from(hk_list[self.sel_hostkey_idx.min(2)]),
                        box_rc: rect_dpi(200, cy, 226, 28, d),
                    });
                    if is_pin {
                        set_edit(self.ed_hostkey_val, 434, cy, 306, 28, false);
                    } else {
                        set_edit(self.ed_hostkey_val, 434, cy, 222, 28, false);
                        buttons.push(ActionBtnSpec {
                            spot: HotSpot::BtnBrowseKh,
                            icon: "",
                            label: String::from(t("common.browse")),
                            style: ButtonStyle::Secondary,
                            rc: rect_dpi(662, cy, 78, 28, d),
                            enabled: true,
                            bold: false,
                        });
                    }
                }
                ProfileBackendKind::Ftp
                | ProfileBackendKind::WebDav
                | ProfileBackendKind::HttpDir
                | ProfileBackendKind::S3 => {
                    let needs_tls_row =
                        !(kind == ProfileBackendKind::Ftp && self.sel_auth_idx == 2);
                    if needs_tls_row {
                        let tls_list = tls_trust_items();
                        let cy = add_row(t("edit.adv.row.tls_check"), false, &mut cur_y);
                        let dd_w = if is_pin { 256 } else { 392 };
                        dropdowns.push(DropdownSpec {
                            spot: HotSpot::DropHostKey,
                            value_text: String::from(tls_list[self.sel_hostkey_idx.min(2)]),
                            box_rc: rect_dpi(200, cy, dd_w, 28, d),
                        });
                        if is_pin {
                            set_edit(self.ed_hostkey_val, 464, cy, 276, 28, false);
                        } else {
                            buttons.push(ActionBtnSpec {
                                spot: HotSpot::BtnResetTlsTrust,
                                icon: "",
                                label: String::from(t("edit.adv.btn.reset_tls_trust")),
                                style: ButtonStyle::Secondary,
                                rc: rect_dpi(600, cy, 140, 28, d),
                                enabled: true,
                                bold: false,
                            });
                        }
                    }
                }
                ProfileBackendKind::Smb => {
                    let cy = add_row(t("edit.adv.row.smb_domain"), false, &mut cur_y);
                    set_edit(self.ed_hostkey_val, 200, cy, 540, 28, false);
                }
                ProfileBackendKind::Nfs => {
                    let cy = add_row(t("edit.adv.row.nfs_mount_port"), false, &mut cur_y);
                    set_edit(self.ed_hostkey_val, 200, cy, 540, 28, false);
                }
                ProfileBackendKind::GoogleDrive
                | ProfileBackendKind::OneDrive
                | ProfileBackendKind::Dropbox => {
                    let cy = add_row(t("edit.adv.row.manual_token"), false, &mut cur_y);
                    set_edit(self.ed_secret, 200, cy, 428, 28, false);
                    buttons.push(ActionBtnSpec {
                        spot: HotSpot::BtnBrowseKh,
                        icon: "",
                        label: String::from(t("edit.adv.btn.refresh_token")),
                        style: ButtonStyle::Secondary,
                        rc: rect_dpi(636, cy, 104, 28, d),
                        enabled: true,
                        bold: false,
                    });
                }
                _ => {}
            }

            // Explorer Override Label & Backend Optimization Toggle Row
            let cy = add_row(t("edit.adv.row.vol_and_opt"), false, &mut cur_y);
            let opt_title = match kind {
                ProfileBackendKind::Sftp => Some(t("opt.sftp_low_spec")),
                ProfileBackendKind::Ftp => Some(t("opt.ftp_cp949")),
                ProfileBackendKind::WebDav => Some(t("opt.webdav_depth1")),
                ProfileBackendKind::S3 => Some(t("opt.s3_vhost")),
                ProfileBackendKind::LocalFolder => Some(t("opt.local_staged")),
                ProfileBackendKind::Smb
                | ProfileBackendKind::Nfs
                | ProfileBackendKind::HttpDir
                | ProfileBackendKind::GoogleDrive
                | ProfileBackendKind::OneDrive
                | ProfileBackendKind::Dropbox => None,
            };
            let label_box_w = if opt_title.is_some() { 226 } else { 540 };
            set_edit(self.ed_label, 200, cy, label_box_w, 28, false);
            if let Some(title) = opt_title {
                adv_opt_switch = Some((
                    title,
                    rect_dpi(700, cy + 4, 40, 20, d),
                    rect_dpi(666, cy + 2, 26, 24, d),
                ));
            }

            // Memory Cache Limits Row
            let cy = add_row(t("edit.adv.row.cache_limits"), false, &mut cur_y);
            adv_inline_tags.push((t("edit.adv.chunk_mib"), rect_dpi(200, cy, 72, 28, d)));
            set_edit(self.ed_chunk_mib, 274, cy, 68, 28, false);
            adv_inline_tags.push((t("edit.adv.max_cache_mib"), rect_dpi(354, cy, 96, 28, d)));
            set_edit(self.ed_cache_mib, 452, cy, 86, 28, false);
            adv_inline_tags.push((t("edit.adv.concurrency"), rect_dpi(554, cy, 84, 28, d)));
            set_edit(self.ed_concurrency, 640, cy, 100, 28, false);

            // Global L2 SSD Block Cache opt-in Row (for remote backends)
            if kind != ProfileBackendKind::LocalFolder {
                let cy = add_row(t("edit.adv.row.disk_cache"), false, &mut cur_y);
                adv_inline_tags.push((t("edit.adv.disk_cache_hint"), rect_dpi(200, cy, 344, 28, d)));
                buttons.push(ActionBtnSpec {
                    spot: HotSpot::BtnOpenDiskCache,
                    icon: ICON_HARD_DRIVE,
                    label: String::from(t("edit.adv.btn.disk_cache_cfg")),
                    style: ButtonStyle::Secondary,
                    rc: rect_dpi(550, cy, 140, 28, d),
                    enabled: true,
                    bold: false,
                });
                adv_disk_cache_toggle = Some(rect_dpi(700, cy + 4, 40, 20, d));
            }
        }

        let rc_adv_card = rect_dpi(22, adv_top, 736, cur_y - adv_top, d);

        let rc_secret_eye = edits
            .iter()
            .find(|e| e.hwnd == self.ed_secret && e.visible)
            .map(|ep| {
                let btn_w = scale_dpi(26, d);
                let btn_h = scale_dpi(22, d);
                let right_inset = scale_dpi(3, d);
                let left =
                    (ep.box_rc.right - right_inset - btn_w).max(ep.box_rc.left + scale_dpi(24, d));
                let top = ep.box_rc.top + ((ep.box_rc.bottom - ep.box_rc.top) - btn_h) / 2;
                rect(left, top, btn_w, btn_h)
            });

        let extra_h = self.extra_height_px();
        let mut footer_buttons = Vec::new();
        if !is_mounted {
            footer_buttons.push(ActionBtnSpec {
                spot: HotSpot::EditSaveAndConnect,
                icon: ICON_PLAY,
                label: String::from(if is_busy_mount {
                    t("edit.connecting")
                } else {
                    t("edit.save_connect")
                }),
                style: ButtonStyle::Accent,
                rc: offset_rect_y(rect_dpi(424, 567, 152, 32, d), extra_h),
                enabled: !is_busy_mount,
                bold: true,
            });
            footer_buttons.push(ActionBtnSpec {
                spot: HotSpot::EditSaveOnly,
                icon: "",
                label: String::from(t("common.save")),
                style: ButtonStyle::Secondary,
                rc: offset_rect_y(rect_dpi(584, 567, 84, 32, d), extra_h),
                enabled: true,
                bold: true,
            });
            footer_buttons.push(ActionBtnSpec {
                spot: HotSpot::EditCancel,
                icon: "",
                label: String::from(t("common.cancel")),
                style: ButtonStyle::Secondary,
                rc: offset_rect_y(rect_dpi(676, 567, 82, 32, d), extra_h),
                enabled: true,
                bold: false,
            });
        } else {
            footer_buttons.push(ActionBtnSpec {
                spot: HotSpot::EditSaveAndReconnect,
                icon: ICON_SYNC,
                label: String::from(t("edit.save_reconnect")),
                style: ButtonStyle::Accent,
                rc: offset_rect_y(rect_dpi(406, 567, 170, 32, d), extra_h),
                enabled: !is_busy_mount,
                bold: true,
            });
            footer_buttons.push(ActionBtnSpec {
                spot: HotSpot::EditSaveOnly,
                icon: "",
                label: String::from(t("common.save")),
                style: ButtonStyle::Secondary,
                rc: offset_rect_y(rect_dpi(584, 567, 84, 32, d), extra_h),
                enabled: true,
                bold: true,
            });
            footer_buttons.push(ActionBtnSpec {
                spot: HotSpot::EditCancel,
                icon: "",
                label: String::from(t("common.back")),
                style: ButtonStyle::Secondary,
                rc: offset_rect_y(rect_dpi(676, 567, 82, 32, d), extra_h),
                enabled: true,
                bold: false,
            });
        }

        EditLayoutPlan {
            rc_caption_min,
            rc_caption_close,
            rc_back,
            rc_test_conn,
            rc_duplicate,
            rc_banner,
            rc_conn_card,
            row_labels,
            dividers,
            edits,
            rc_secret_eye,
            dropdowns,
            buttons,
            rc_opts_card,
            rc_toggle_automount,
            rc_toggle_readonly,
            rc_help_filelock,
            rc_toggle_filelock,
            rc_adv_card,
            rc_adv_header,
            adv_opt_switch,
            adv_disk_cache_toggle,
            adv_inline_tags,
            footer_buttons,
        }
    }

    fn sync_edit_controls(&self) {
        let all = [
            self.ed_name,
            self.ed_label,
            self.ed_host,
            self.ed_port,
            self.ed_user,
            self.ed_keypath,
            self.ed_secret,
            self.ed_hostkey_val,
            self.ed_path_or_root,
            self.ed_chunk_mib,
            self.ed_cache_mib,
            self.ed_concurrency,
        ];

        match self.view {
            ViewMode::Dashboard => {
                for h in all {
                    unsafe {
                        ShowWindow(h, SW_HIDE);
                    }
                }
            }
            ViewMode::EditProfile { is_new } => {
                let d = self.effective_dpi();
                let pad_x = scale_dpi(9, d);
                let pad_y = scale_dpi(6, d);
                let plan = self.compute_edit_layout(is_new);
                for ep in &plan.edits {
                    unsafe {
                        SendMessageW(ep.hwnd, EM_SETREADONLY, usize::from(ep.read_only), 0);
                        if ep.visible {
                            let eye_reserve =
                                if ep.hwnd == self.ed_secret && plan.rc_secret_eye.is_some() {
                                    scale_dpi(24, d)
                                } else {
                                    0
                                };
                            let ix = ep.box_rc.left + pad_x;
                            let iy = ep.box_rc.top + pad_y;
                            let iw =
                                ((ep.box_rc.right - ep.box_rc.left) - pad_x * 2 - eye_reserve)
                                    .max(16);
                            let ih = ((ep.box_rc.bottom - ep.box_rc.top) - pad_y * 2).max(14);
                            SetWindowPos(
                                ep.hwnd,
                                0,
                                ix,
                                iy,
                                iw,
                                ih,
                                SWP_NOZORDER | SWP_NOACTIVATE,
                            );
                            ShowWindow(ep.hwnd, SW_SHOW);
                        } else {
                            ShowWindow(ep.hwnd, SW_HIDE);
                        }
                    }
                }
            }
        }

        unsafe {
            InvalidateRect(self.hwnd_self, core::ptr::null(), 0);
        }
    }

    /// Maps client `(x, y)` inside the unified custom title bar (`y < TITLEBAR_H`) to Win32
    /// non-client hit-test codes (`HTSYSMENU`, `HTCAPTION`, or `HTCLIENT` for interactive buttons).
    fn hit_test_nc_zone(&self, x: i32, y: i32) -> isize {
        let d = self.effective_dpi();
        let tb_h = scale_dpi(TITLEBAR_H, d);
        if y >= 0 && y < tb_h {
            if self.hit_test(x, y).is_some() {
                return HTCLIENT;
            }
            if let ViewMode::EditProfile { is_new } = self.view {
                let plan = self.compute_edit_layout(is_new);
                if pt_in_rect(plan.rc_test_conn, x, y) {
                    return HTCLIENT;
                }
            }
            // Top-left `[V]` app icon opens native Windows System Menu on click / closes on double-click
            if pt_in_rect(rect_dpi(8, 0, 32, TITLEBAR_H, d), x, y) {
                return HTSYSMENU;
            }
            return HTCAPTION;
        }
        HTCLIENT
    }

    fn hit_test(&self, x: i32, y: i32) -> Option<HotSpot> {
        match self.view {
            ViewMode::Dashboard => {
                let plan = self.compute_dashboard_layout();
                if pt_in_rect(plan.rc_caption_close, x, y) {
                    return Some(HotSpot::CaptionClose);
                }
                if pt_in_rect(plan.rc_caption_min, x, y) {
                    return Some(HotSpot::CaptionMinimize);
                }
                if pt_in_rect(plan.rc_btn_add, x, y) {
                    return Some(HotSpot::DashAddDrive);
                }
                if pt_in_rect(plan.rc_btn_tools, x, y) {
                    return Some(HotSpot::DashTools);
                }
                if pt_in_rect(plan.rc_btn_feedback, x, y) {
                    return Some(HotSpot::DashOpenFeedback);
                }
                if pt_in_rect(plan.rc_btn_about, x, y) {
                    return Some(HotSpot::DashOpenAbout);
                }
                if let Some((_, dismiss_rc)) = plan.rc_banner {
                    if pt_in_rect(dismiss_rc, x, y) {
                        return Some(HotSpot::DismissBanner);
                    }
                }
                if let Some(empty_rc) = plan.rc_empty_add {
                    if pt_in_rect(empty_rc, x, y) {
                        return Some(HotSpot::DashEmptyAddDrive);
                    }
                }
                if let Some(thumb_rc) = plan.rc_scroll_thumb {
                    if pt_in_rect(thumb_rc, x, y) {
                        return Some(HotSpot::DashScrollThumb);
                    }
                    if pt_in_rect(plan.rc_scroll_track, x, y) {
                        return Some(HotSpot::DashScrollTrack);
                    }
                }
                if pt_in_rect(plan.rc_list_clip, x, y) {
                    for row in &plan.rows {
                        if !pt_in_rect(row.card_rc, x, y) {
                            continue;
                        }
                        let (prof, st) = &self.rows[row.idx];
                        let is_mounted = matches!(st, MountState::Mounted { .. });
                        let is_busy = matches!(st, MountState::Connecting | MountState::Unmounting);
                        if !is_busy && pt_in_rect(row.btn_mount, x, y) {
                            return Some(HotSpot::DashRowMount(row.idx));
                        }
                        if is_mounted && pt_in_rect(row.btn_explore, x, y) {
                            return Some(HotSpot::DashRowExplore(row.idx));
                        }
                        if pt_in_rect(row.btn_edit, x, y) {
                            return Some(HotSpot::DashRowEdit(row.idx));
                        }
                        if !is_mounted && !is_busy && pt_in_rect(row.btn_delete, x, y) {
                            return Some(HotSpot::DashRowDelete(row.idx));
                        }
                        if is_mounted && pt_in_rect(row.vol_widget_rc, x, y) {
                            if let Some(rep) = self.manager.profile_cached_volume_space(&prof.id) {
                                if !rep.volumes.is_empty() {
                                    let bar_idx = hit_test_volume_bar_index(
                                        row.vol_widget_rc,
                                        rep.volumes.len(),
                                        x,
                                        y,
                                        self.effective_dpi(),
                                    );
                                    return Some(HotSpot::DashRowVolumeBar(row.idx, bar_idx));
                                }
                            }
                        }
                        return Some(HotSpot::DashRowBody(row.idx));
                    }
                }
                if pt_in_rect(plan.rc_toggle_startup, x, y) {
                    return Some(HotSpot::ToggleWinStartup);
                }
                if pt_in_rect(plan.rc_toggle_notifs, x, y) || pt_in_rect(plan.rc_notif_label, x, y) {
                    return Some(HotSpot::ToggleNotifications);
                }
                if let Some(wf_rc) = plan.rc_winfsp_btn {
                    if pt_in_rect(wf_rc, x, y) {
                        return Some(HotSpot::WinFspInstallBtn);
                    }
                }
                if pt_in_rect(plan.rc_lang_dropdown, x, y) {
                    return Some(HotSpot::DashLanguageDropdown);
                }
                None
            }
            ViewMode::EditProfile { is_new } => {
                let plan = self.compute_edit_layout(is_new);
                if pt_in_rect(plan.rc_caption_close, x, y) {
                    return Some(HotSpot::CaptionClose);
                }
                if pt_in_rect(plan.rc_caption_min, x, y) {
                    return Some(HotSpot::CaptionMinimize);
                }
                if pt_in_rect(plan.rc_back, x, y) {
                    return Some(HotSpot::EditBack);
                }
                if !self.test_conn_busy && pt_in_rect(plan.rc_test_conn, x, y) {
                    return Some(HotSpot::EditTestConn);
                }
                if let Some(dup_rc) = plan.rc_duplicate {
                    if pt_in_rect(dup_rc, x, y) {
                        return Some(HotSpot::EditDuplicate);
                    }
                }
                if let Some((_, dismiss_rc)) = plan.rc_banner {
                    if pt_in_rect(dismiss_rc, x, y) {
                        return Some(HotSpot::DismissBanner);
                    }
                }
                for dd in &plan.dropdowns {
                    if pt_in_rect(dd.box_rc, x, y) {
                        return Some(dd.spot);
                    }
                }
                for btn in &plan.buttons {
                    if btn.enabled && pt_in_rect(btn.rc, x, y) {
                        return Some(btn.spot);
                    }
                }
                if pt_in_rect(plan.rc_toggle_automount, x, y) {
                    return Some(HotSpot::ToggleAutoMount);
                }
                if pt_in_rect(plan.rc_toggle_readonly, x, y) {
                    return Some(HotSpot::ToggleReadOnly);
                }
                if pt_in_rect(plan.rc_help_filelock, x, y) {
                    return Some(HotSpot::BtnFileLockHelp);
                }
                if pt_in_rect(plan.rc_toggle_filelock, x, y) {
                    return Some(HotSpot::ToggleFileLock);
                }
                if pt_in_rect(plan.rc_adv_header, x, y) {
                    return Some(HotSpot::AccordionAdvanced);
                }
                if let Some((_, toggle_rc, help_rc)) = plan.adv_opt_switch {
                    if pt_in_rect(toggle_rc, x, y) {
                        return Some(HotSpot::ToggleBackendOpt);
                    }
                    if pt_in_rect(help_rc, x, y) {
                        return Some(HotSpot::BtnBackendOptHelp);
                    }
                }
                if let Some(dc_toggle_rc) = plan.adv_disk_cache_toggle {
                    if pt_in_rect(dc_toggle_rc, x, y) {
                        return Some(HotSpot::ToggleDiskCache);
                    }
                }
                for btn in &plan.footer_buttons {
                    if btn.enabled && pt_in_rect(btn.rc, x, y) {
                        return Some(btn.spot);
                    }
                }
                if let Some(eye_rc) = plan.rc_secret_eye {
                    if pt_in_rect(eye_rc, x, y) {
                        return Some(HotSpot::BtnToggleSecretReveal);
                    }
                }
                for ep in &plan.edits {
                    if ep.visible && pt_in_rect(ep.box_rc, x, y) {
                        return Some(HotSpot::InputBox(ep.hwnd));
                    }
                }
                None
            }
        }
    }

    // ─── Painting (`Dashboard` & `EditProfile`) ───────────────────────────

    fn paint(&self, hwnd: isize) {
        let mut ps: PAINTSTRUCT = unsafe { zeroed() };
        let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
        if hdc == 0 {
            return;
        }
        let mut crc = RECT::default();
        unsafe {
            GetClientRect(hwnd, &mut crc);
        }

        if let Some(cv) = FluentCanvas::new(hdc, crc.right, crc.bottom) {
            cv.fill_rect(crc, self.palette.bg_window);
            match self.view {
                ViewMode::Dashboard => self.paint_dashboard(&cv),
                ViewMode::EditProfile { is_new } => self.paint_edit_profile(&cv, is_new),
            }
            cv.present_to(hdc);
        }

        unsafe {
            EndPaint(hwnd, &ps);
        }
    }

    fn paint_banner(&self, cv: &FluentCanvas, banner_rc: RECT, dismiss_rc: RECT) {
        let Some(ref b) = self.banner else {
            return;
        };
        let p = &self.palette;
        let d = self.effective_dpi();
        let (bg, bd, fg, prefix) = match b.kind {
            BannerKind::Success => (p.success_soft_bg, p.success_border, p.success_text, "✓  "),
            BannerKind::Info => (p.bg_nav_selected, p.border_input, p.accent_indicator, "ⓘ  "),
            BannerKind::Warning => (p.warning_soft_bg, p.warning_border, p.warning_text, "!  "),
            BannerKind::Error => (p.danger_soft_bg, p.danger_border, p.danger_text, "✕  "),
        };
        cv.draw_card(banner_rc, scale_dpi(6, d) as f32, bg, bd);
        let show_spinner = b.kind == BannerKind::Info && self.has_active_spinner();
        if show_spinner {
            let track = if p.is_dark {
                Color::rgba(255, 255, 255, 28)
            } else {
                Color::rgba(0, 0, 0, 24)
            };
            cv.draw_spinner_arc(
                (banner_rc.left + scale_dpi(18, d)) as f32,
                (banner_rc.top + banner_rc.bottom) as f32 * 0.5,
                scale_dpi(6, d) as f32,
                self.spinner_deg,
                track,
                fg,
                scale_dpi(1, d).max(1) as f32 * 1.55,
            );
            cv.draw_text(
                rect(
                    banner_rc.left + scale_dpi(31, d),
                    banner_rc.top,
                    (dismiss_rc.left - banner_rc.left - scale_dpi(35, d)).max(20),
                    banner_rc.bottom - banner_rc.top,
                ),
                &b.text,
                self.fonts.caption_bold,
                fg,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        } else {
            let msg = format!("{prefix}{}", b.text);
            cv.draw_text(
                rect(
                    banner_rc.left + scale_dpi(12, d),
                    banner_rc.top,
                    (dismiss_rc.left - banner_rc.left - scale_dpi(16, d)).max(20),
                    banner_rc.bottom - banner_rc.top,
                ),
                &msg,
                self.fonts.caption_bold,
                fg,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
        cv.draw_button(
            dismiss_rc,
            "✕",
            ButtonStyle::Ghost,
            self.hovered == Some(HotSpot::DismissBanner),
            self.pressed == Some(HotSpot::DismissBanner),
            true,
            self.fonts.caption_bold,
            p,
            d,
        );
    }

    /// Draws the shared VS Code / Windows 11 unified top title bar background, bottom hairline,
    /// left `[V]` brand emblem, right vertical divider, and full-bleed `—` / `✕` caption buttons.
    fn paint_titlebar_chrome(
        &self,
        cv: &FluentCanvas,
        rc_min: RECT,
        rc_close: RECT,
        active_mounts: bool,
    ) {
        let p = &self.palette;
        let d = self.effective_dpi();
        let tb_h = scale_dpi(TITLEBAR_H, d);

        cv.fill_rect(rect(0, 0, cv.width, tb_h), p.bg_titlebar);
        cv.draw_hline(0, cv.width, tb_h - 1, p.border_divider);

        cv.draw_brand_badge(
            scale_dpi(14, d),
            scale_dpi(10, d),
            scale_dpi(22, d),
            false,
        );
        let _ = active_mounts;

        let sep_x = scale_dpi(678, d);
        cv.draw_vline(sep_x, scale_dpi(12, d), scale_dpi(30, d), p.border_divider);

        cv.draw_caption_button(
            rc_min,
            false,
            self.hovered == Some(HotSpot::CaptionMinimize),
            self.pressed == Some(HotSpot::CaptionMinimize),
            self.window_active,
            &self.fonts,
            p,
        );
        cv.draw_caption_button(
            rc_close,
            true,
            self.hovered == Some(HotSpot::CaptionClose),
            self.pressed == Some(HotSpot::CaptionClose),
            self.window_active,
            &self.fonts,
            p,
        );
    }

    fn paint_dashboard(&self, cv: &FluentCanvas) {
        let p = &self.palette;
        let d = self.effective_dpi();
        let r_card = scale_dpi(8, d) as f32;
        let plan = self.compute_dashboard_layout();
        let active_cnt = self.manager.active_mount_count();

        // 1. Unified VS Code / Windows 11 Top Title Bar (single row, zero duplicate header!)
        self.paint_titlebar_chrome(cv, plan.rc_caption_min, plan.rc_caption_close, active_cnt > 0);

        let title_fg = if self.window_active {
            p.text_primary
        } else {
            p.text_muted
        };
        cv.draw_text(
            rect_dpi(44, 0, 88, TITLEBAR_H, d),
            "VeloMount",
            self.fonts.section,
            title_fg,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        if active_cnt > 0 {
            let count_s = active_cnt.to_string();
            cv.draw_pill_badge(
                rect_dpi(134, 11, 114, 20, d),
                &tf("dash.connected_pill", &[("count", count_s.as_str())]),
                p.success_soft_bg,
                p.success_text,
                self.fonts.caption_bold,
            );
        }

        cv.draw_icon_text_button(
            plan.rc_btn_add,
            ICON_ADD,
            t("dash.add_drive"),
            ButtonStyle::Accent,
            self.hovered == Some(HotSpot::DashAddDrive),
            self.pressed == Some(HotSpot::DashAddDrive),
            true,
            &self.fonts,
            true,
            p,
            d,
        );
        cv.draw_icon_text_button(
            plan.rc_btn_tools,
            ICON_SETTINGS,
            t("dash.tools"),
            ButtonStyle::Ghost,
            self.hovered == Some(HotSpot::DashTools),
            self.pressed == Some(HotSpot::DashTools),
            true,
            &self.fonts,
            false,
            p,
            d,
        );
        cv.draw_icon_text_button(
            plan.rc_btn_feedback,
            ICON_FEEDBACK,
            t("dash.feedback"),
            ButtonStyle::Ghost,
            self.hovered == Some(HotSpot::DashOpenFeedback),
            self.pressed == Some(HotSpot::DashOpenFeedback),
            true,
            &self.fonts,
            false,
            p,
            d,
        );
        cv.draw_icon_text_button(
            plan.rc_btn_about,
            ICON_INFO,
            t("dash.about"),
            ButtonStyle::Ghost,
            self.hovered == Some(HotSpot::DashOpenAbout),
            self.pressed == Some(HotSpot::DashOpenAbout),
            true,
            &self.fonts,
            false,
            p,
            d,
        );

        if let Some((b_rc, d_rc)) = plan.rc_banner {
            self.paint_banner(cv, b_rc, d_rc);
        }

        // 2. Main Drive Cards Area (synchronized GDI + GDI+ viewport clip!)
        let saved = cv.set_clip_rect(plan.rc_list_clip);

        if self.rows.is_empty() {
            let empty_dy = self.extra_height_px() / 2;
            let empty_card = offset_rect_y(rect_dpi(22, 108, 736, 260, d), empty_dy);
            cv.draw_card(empty_card, r_card, p.bg_card, p.border_card);
            if self.fonts.icon_lg != 0 {
                cv.draw_text(
                    offset_rect_y(rect_dpi(360, 152, 60, 44, d), empty_dy),
                    ICON_CLOUD,
                    self.fonts.icon_lg,
                    p.accent_indicator,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );
            }
            cv.draw_text(
                offset_rect_y(rect_dpi(120, 206, 540, 28, d), empty_dy),
                t("dash.empty_title"),
                self.fonts.hero,
                p.text_primary,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
            cv.draw_text(
                offset_rect_y(rect_dpi(70, 240, 640, 36, d), empty_dy),
                t("dash.empty_subtitle"),
                self.fonts.body,
                p.text_secondary,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
            if let Some(add_rc) = plan.rc_empty_add {
                cv.draw_icon_text_button(
                    add_rc,
                    ICON_ADD,
                    t("dash.empty_add"),
                    ButtonStyle::Accent,
                    self.hovered == Some(HotSpot::DashEmptyAddDrive),
                    self.pressed == Some(HotSpot::DashEmptyAddDrive),
                    true,
                    &self.fonts,
                    true,
                    p,
                    d,
                );
            }
        } else {
            let reordering_src = match self.dash_drag {
                Some(DashDragMode::ReorderingCard { from_idx, .. }) => Some(from_idx),
                _ => None,
            };
            for row in &plan.rows {
                if row.card_rc.bottom < plan.rc_list_clip.top
                    || row.card_rc.top > plan.rc_list_clip.bottom
                {
                    continue;
                }
                let (prof, st) = &self.rows[row.idx];
                let is_mounted = matches!(st, MountState::Mounted { .. });
                let is_busy = matches!(st, MountState::Connecting | MountState::Unmounting);
                let is_selected = self.selected_row == Some(row.idx);
                let is_drag_source = reordering_src == Some(row.idx);
                let row_hovered = reordering_src.is_none()
                    && matches!(
                        self.hovered,
                        Some(HotSpot::DashRowBody(i))
                            | Some(HotSpot::DashRowVolumeBar(i, _))
                            | Some(HotSpot::DashRowMount(i))
                            | Some(HotSpot::DashRowExplore(i))
                            | Some(HotSpot::DashRowEdit(i))
                            | Some(HotSpot::DashRowDelete(i))
                        if i == row.idx
                    );

                let card_border = if is_drag_source {
                    p.accent_indicator
                } else {
                    p.border_card
                };
                cv.draw_card(
                    row.card_rc,
                    r_card,
                    if row_hovered || is_drag_source {
                        p.bg_card_hover
                    } else {
                        p.bg_card
                    },
                    card_border,
                );
                if is_selected {
                    let pill_w = scale_dpi(3, d).max(2) as f32;
                    let pill_h = scale_dpi(28, d) as f32;
                    let pill_y =
                        ((row.card_rc.top + row.card_rc.bottom) as f32 - pill_h) * 0.5;
                    cv.fill_round_rect_f(
                        (row.card_rc.left + scale_dpi(3, d)) as f32,
                        pill_y,
                        pill_w,
                        pill_h,
                        pill_w * 0.5,
                        p.accent_indicator,
                    );
                }

                // Left Protocol Icon Tile (44x44) — unified 1:1 with Windows 11 Explorer drive badge
                let tile_rc = rect(
                    row.card_rc.left + scale_dpi(14, d),
                    row.card_rc.top + scale_dpi(14, d),
                    scale_dpi(44, d),
                    scale_dpi(44, d),
                );
                cv.draw_protocol_tile(tile_rc, icon_index_for_profile(prof), p.is_dark);

                // Drive Letter Framed Badge (`Z:` or Auto) + Profile Name
                let drv_text = match st.mounted_drive() {
                    Some(drv) => drv.to_string(),
                    None if prof.drive_letter == "*" || prof.drive_letter.is_empty() => {
                        String::from(t("common.auto"))
                    }
                    None => prof.drive_letter.clone(),
                };
                let badge_rc = rect(
                    row.card_rc.left + scale_dpi(70, d),
                    row.card_rc.top + scale_dpi(13, d),
                    scale_dpi(42, d),
                    scale_dpi(20, d),
                );
                if is_mounted {
                    let (badge_bg, badge_bd) = if p.is_dark {
                        (Color::rgb(52, 52, 52), Color::rgba(255, 255, 255, 38))
                    } else {
                        (Color::rgb(238, 240, 244), Color::rgba(0, 0, 0, 34))
                    };
                    cv.draw_card(badge_rc, scale_dpi(4, d) as f32, badge_bg, badge_bd);
                    cv.draw_text(
                        badge_rc,
                        &drv_text,
                        self.fonts.caption_bold,
                        p.text_primary,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                } else {
                    cv.draw_card(
                        badge_rc,
                        scale_dpi(4, d) as f32,
                        p.bg_card_subtle,
                        p.border_input,
                    );
                    cv.draw_text(
                        badge_rc,
                        &drv_text,
                        self.fonts.caption_bold,
                        p.text_secondary,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                }

                let vol_report = is_mounted
                    .then(|| self.manager.profile_cached_volume_space(&prof.id))
                    .flatten()
                    .filter(|r| !r.volumes.is_empty());
                let title_w = if vol_report.is_some() { 192 } else { 348 };
                let sub_w = if vol_report.is_some() { 242 } else { 400 };

                let mut title_str = prof.name.clone();
                if prof.mount_mode == DriveMountMode::LocalDisk {
                    title_str.push_str(&format!("  [{}]", t("common.local_disk_tag")));
                }
                if prof.read_only {
                    title_str.push_str(&format!("  [{}]", t("common.read_only_tag")));
                }
                cv.draw_text(
                    rect(
                        row.card_rc.left + scale_dpi(120, d),
                        row.card_rc.top + scale_dpi(11, d),
                        scale_dpi(title_w, d),
                        scale_dpi(24, d),
                    ),
                    &title_str,
                    self.fonts.section,
                    p.text_primary,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );

                // Second line: Endpoint + Live Throughput / Upload Progress / Status
                let ep_summary = format_profile_endpoint_summary(prof);
                let (sub_line, sub_col) = match st {
                    MountState::Mounted { .. } => self.format_mounted_card_status(prof, &ep_summary),
                    MountState::Waiting {
                        remaining_secs,
                        retry_attempt,
                    } => (
                        format_waiting_subtitle(&ep_summary, *remaining_secs, *retry_attempt),
                        p.warning_text,
                    ),
                    MountState::Connecting => (
                        tf(
                            "dash.status_connecting",
                            &[("endpoint", ep_summary.as_str())],
                        ),
                        p.warning_text,
                    ),
                    MountState::Unmounting => (
                        tf(
                            "dash.status_unmounting",
                            &[("endpoint", ep_summary.as_str())],
                        ),
                        p.warning_text,
                    ),
                    MountState::Error(e) => (
                        tf("dash.status_error", &[("error", e.as_str())]),
                        p.danger_text,
                    ),
                    MountState::Stopped => (ep_summary, p.text_muted),
                };
                let sub_left = row.card_rc.left + scale_dpi(70, d);
                let sub_top = row.card_rc.top + scale_dpi(39, d);
                let sub_h = scale_dpi(20, d);
                let sub_w_px = scale_dpi(sub_w, d);
                if let Some(rest_text) = sub_line.strip_prefix("● ") {
                    let dot_col = match st {
                        MountState::Mounted { .. } => {
                            if sub_col == p.warning_text {
                                p.warning
                            } else if sub_col == p.accent_indicator {
                                p.accent_indicator
                            } else {
                                p.success
                            }
                        }
                        MountState::Waiting { .. }
                        | MountState::Connecting
                        | MountState::Unmounting => p.warning,
                        MountState::Error(_) => p.danger,
                        MountState::Stopped => p.text_muted,
                    };
                    let dot_r = (scale_dpi(3, d).max(3) as f32) * 1.05;
                    cv.fill_circle(
                        (sub_left + scale_dpi(4, d)) as f32,
                        (sub_top + sub_h / 2) as f32,
                        dot_r,
                        dot_col,
                    );
                    let txt_off = scale_dpi(12, d);
                    cv.draw_text(
                        rect(
                            sub_left + txt_off,
                            sub_top,
                            (sub_w_px - txt_off).max(20),
                            sub_h,
                        ),
                        rest_text,
                        self.fonts.caption,
                        sub_col,
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                } else {
                    cv.draw_text(
                        rect(sub_left, sub_top, sub_w_px, sub_h),
                        &sub_line,
                        self.fonts.caption,
                        sub_col,
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                }

                // Inline Mini Volume Capacity Meter (1-vol horizontal bar or N-vol vertical column graph)
                if let Some(ref rep) = vol_report {
                    let (widget_hovered, hovered_bar) = match self.hovered {
                        Some(HotSpot::DashRowVolumeBar(i, bar)) if i == row.idx => (true, bar),
                        _ => (false, None),
                    };
                    draw_inline_volume_widget(
                        cv,
                        row.vol_widget_rc,
                        rep,
                        hovered_bar,
                        widget_hovered,
                        &self.fonts,
                        p,
                        d,
                    );
                }

                // Right 4 Action Buttons: [Connect/Disconnect] [Open] [Edit] [Delete]
                if is_mounted {
                    cv.draw_icon_text_button(
                        row.btn_mount,
                        ICON_STOP,
                        t("dash.btn_disconnect"),
                        ButtonStyle::DangerOutline,
                        self.hovered == Some(HotSpot::DashRowMount(row.idx)),
                        self.pressed == Some(HotSpot::DashRowMount(row.idx)),
                        true,
                        &self.fonts,
                        true,
                        p,
                        d,
                    );
                } else if is_busy {
                    cv.draw_button(
                        row.btn_mount,
                        "",
                        ButtonStyle::Secondary,
                        false,
                        false,
                        false,
                        self.fonts.caption_bold,
                        p,
                        d,
                    );
                    let track = if p.is_dark {
                        Color::rgba(255, 255, 255, 28)
                    } else {
                        Color::rgba(0, 0, 0, 24)
                    };
                    cv.draw_spinner_arc(
                        (row.btn_mount.left + scale_dpi(21, d)) as f32,
                        (row.btn_mount.top + row.btn_mount.bottom) as f32 * 0.5,
                        scale_dpi(6, d) as f32,
                        self.spinner_deg,
                        track,
                        p.accent_indicator,
                        scale_dpi(1, d).max(1) as f32 * 1.6,
                    );
                    cv.draw_text(
                        rect(
                            row.btn_mount.left + scale_dpi(33, d),
                            row.btn_mount.top,
                            (row.btn_mount.right - row.btn_mount.left - scale_dpi(39, d)).max(20),
                            row.btn_mount.bottom - row.btn_mount.top,
                        ),
                        t("dash.btn_busy"),
                        self.fonts.caption_bold,
                        p.text_secondary,
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                    );
                } else {
                    cv.draw_icon_text_button(
                        row.btn_mount,
                        ICON_PLAY,
                        t("dash.btn_connect"),
                        ButtonStyle::Accent,
                        self.hovered == Some(HotSpot::DashRowMount(row.idx)),
                        self.pressed == Some(HotSpot::DashRowMount(row.idx)),
                        true,
                        &self.fonts,
                        true,
                        p,
                        d,
                    );
                }

                cv.draw_icon_only_button(
                    row.btn_explore,
                    ICON_FOLDER_OPEN,
                    t("dash.btn_open"),
                    ButtonStyle::Secondary,
                    self.hovered == Some(HotSpot::DashRowExplore(row.idx)),
                    self.pressed == Some(HotSpot::DashRowExplore(row.idx)),
                    is_mounted,
                    &self.fonts,
                    p,
                    d,
                );
                cv.draw_icon_only_button(
                    row.btn_edit,
                    ICON_SETTINGS,
                    t("dash.btn_edit"),
                    ButtonStyle::Secondary,
                    self.hovered == Some(HotSpot::DashRowEdit(row.idx)),
                    self.pressed == Some(HotSpot::DashRowEdit(row.idx)),
                    true,
                    &self.fonts,
                    p,
                    d,
                );
                cv.draw_icon_only_button(
                    row.btn_delete,
                    ICON_DELETE,
                    t("dash.btn_delete"),
                    ButtonStyle::DangerOutline,
                    self.hovered == Some(HotSpot::DashRowDelete(row.idx)),
                    self.pressed == Some(HotSpot::DashRowDelete(row.idx)),
                    !is_mounted && !is_busy,
                    &self.fonts,
                    p,
                    d,
                );
            }

            // Drag-and-drop card reordering insertion guide line
            if let Some(DashDragMode::ReorderingCard {
                from_idx,
                target_slot,
            }) = self.dash_drag
            {
                if target_slot != from_idx && target_slot != from_idx + 1 && !plan.rows.is_empty() {
                    let guide_y = if target_slot == 0 {
                        plan.rows[0].card_rc.top - scale_dpi(3, d)
                    } else if target_slot >= plan.rows.len() {
                        plan.rows[plan.rows.len() - 1].card_rc.bottom + scale_dpi(3, d)
                    } else {
                        (plan.rows[target_slot - 1].card_rc.bottom
                            + plan.rows[target_slot].card_rc.top)
                            / 2
                    };
                    cv.draw_drop_indicator(
                        scale_dpi(24, d),
                        scale_dpi(756, d),
                        guide_y,
                        p.accent_indicator,
                        d,
                    );
                }
            }

            // Slim Windows 11 overlay scrollbar when drive list overflows viewport
            if let Some(thumb_rc) = plan.rc_scroll_thumb {
                let sb_active = matches!(self.dash_drag, Some(DashDragMode::Scrollbar { .. }))
                    || matches!(
                        self.hovered,
                        Some(HotSpot::DashScrollThumb | HotSpot::DashScrollTrack)
                    );
                cv.draw_scrollbar(plan.rc_scroll_track, thumb_rc, sb_active, p, d);
            }
        }

        cv.reset_clip(saved);

        // 3. Bottom System Preferences Bar (Startup | Tray Notifications | WinFsp / Language)
        let extra_h = self.extra_height_px();
        cv.draw_card(plan.rc_bottom_bar, r_card, p.bg_card, p.border_card);
        cv.draw_text(
            offset_rect_y(rect_dpi(38, 548, 170, 46, d), extra_h),
            t("dash.opt_startup"),
            self.fonts.body,
            p.text_primary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        cv.draw_toggle_switch(
            plan.rc_toggle_startup,
            self.val_win_startup,
            self.hovered == Some(HotSpot::ToggleWinStartup),
            true,
            p,
            d,
        );
        cv.draw_vline(
            scale_dpi(266, d),
            scale_dpi(558, d) + extra_h,
            scale_dpi(584, d) + extra_h,
            p.border_divider,
        );
        let (notif_label, notif_color) = match self.val_notifications {
            NotificationMode::Off => (t("dash.opt_notif_off"), p.text_secondary),
            NotificationMode::ErrorsOnly => (t("dash.opt_notif_errors"), p.warning_text),
            NotificationMode::All => (t("dash.opt_notif_all"), p.text_primary),
        };
        cv.draw_text(
            plan.rc_notif_label,
            notif_label,
            self.fonts.body,
            notif_color,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        cv.draw_tri_toggle_switch(
            plan.rc_toggle_notifs,
            self.val_notifications.as_index(),
            self.hovered == Some(HotSpot::ToggleNotifications),
            true,
            p,
            d,
        );
        cv.draw_vline(
            scale_dpi(492, d),
            scale_dpi(558, d) + extra_h,
            scale_dpi(584, d) + extra_h,
            p.border_divider,
        );

        if let Some(wf_rc) = plan.rc_winfsp_btn {
            cv.draw_button(
                wf_rc,
                t("dash.winfsp_setup"),
                ButtonStyle::Accent,
                self.hovered == Some(HotSpot::WinFspInstallBtn),
                self.pressed == Some(HotSpot::WinFspInstallBtn),
                true,
                self.fonts.caption_bold,
                p,
                d,
            );
        } else {
            cv.draw_text(
                offset_rect_y(rect_dpi(504, 548, 114, 46, d), extra_h),
                t("lang.label"),
                self.fonts.body,
                p.text_secondary,
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            );
        }
        cv.draw_dropdown_box(
            plan.rc_lang_dropdown,
            &current_selector_label(),
            self.hovered == Some(HotSpot::DashLanguageDropdown),
            true,
            self.fonts.body,
            p,
            d,
        );
    }

    fn paint_edit_profile(&self, cv: &FluentCanvas, is_new: bool) {
        let p = &self.palette;
        let d = self.effective_dpi();
        let r_card = scale_dpi(8, d) as f32;
        let plan = self.compute_edit_layout(is_new);
        let focused_hwnd = unsafe { GetFocus() };
        let cur_kind = self.current_backend();
        let active_cnt = self.manager.active_mount_count();

        // 1. Unified VS Code / Windows 11 Top Title Bar with Back Navigation & Actions
        self.paint_titlebar_chrome(cv, plan.rc_caption_min, plan.rc_caption_close, active_cnt > 0);

        cv.draw_icon_text_button(
            plan.rc_back,
            ICON_BACK,
            t("common.back"),
            ButtonStyle::Ghost,
            self.hovered == Some(HotSpot::EditBack),
            self.pressed == Some(HotSpot::EditBack),
            true,
            &self.fonts,
            false,
            p,
            d,
        );
        let header_title = if is_new {
            t("edit.title_new")
        } else {
            t("edit.title_existing")
        };
        let title_fg = if self.window_active {
            p.text_primary
        } else {
            p.text_muted
        };
        cv.draw_text(
            rect_dpi(146, 0, 156, TITLEBAR_H, d),
            header_title,
            self.fonts.section,
            title_fg,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        let edit_icon_idx = if self.editing_profile.backend_kind == cur_kind {
            icon_index_for_profile(&self.editing_profile)
        } else {
            icon_index_for_backend_kind(cur_kind)
        };
        cv.draw_protocol_tile(rect_dpi(304, 11, 20, 20, d), edit_icon_idx, p.is_dark);
        let (ptag, _, pbg, pfg) = backend_visual_spec(cur_kind, p.is_dark);
        cv.draw_pill_badge(
            rect_dpi(330, 10, 92, 22, d),
            ptag,
            pbg,
            pfg,
            self.fonts.caption_bold,
        );

        if self.test_conn_busy {
            cv.draw_button(
                plan.rc_test_conn,
                "",
                ButtonStyle::Secondary,
                false,
                false,
                false,
                self.fonts.body,
                p,
                d,
            );
            let track = if p.is_dark {
                Color::rgba(255, 255, 255, 28)
            } else {
                Color::rgba(0, 0, 0, 24)
            };
            cv.draw_spinner_arc(
                (plan.rc_test_conn.left + scale_dpi(18, d)) as f32,
                (plan.rc_test_conn.top + plan.rc_test_conn.bottom) as f32 * 0.5,
                scale_dpi(6, d) as f32,
                self.spinner_deg,
                track,
                p.accent_indicator,
                scale_dpi(1, d).max(1) as f32 * 1.55,
            );
            cv.draw_text(
                rect(
                    plan.rc_test_conn.left + scale_dpi(30, d),
                    plan.rc_test_conn.top,
                    (plan.rc_test_conn.right - plan.rc_test_conn.left - scale_dpi(36, d)).max(20),
                    plan.rc_test_conn.bottom - plan.rc_test_conn.top,
                ),
                t("edit.test_busy"),
                self.fonts.body,
                p.text_secondary,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
        } else {
            cv.draw_icon_text_button(
                plan.rc_test_conn,
                ICON_SYNC,
                t("edit.test_conn"),
                ButtonStyle::Secondary,
                self.hovered == Some(HotSpot::EditTestConn),
                self.pressed == Some(HotSpot::EditTestConn),
                true,
                &self.fonts,
                false,
                p,
                d,
            );
        }
        if let Some(dup_rc) = plan.rc_duplicate {
            cv.draw_icon_text_button(
                dup_rc,
                ICON_COPY,
                t("common.duplicate"),
                ButtonStyle::Ghost,
                self.hovered == Some(HotSpot::EditDuplicate),
                self.pressed == Some(HotSpot::EditDuplicate),
                true,
                &self.fonts,
                false,
                p,
                d,
            );
        }

        if let Some((b_rc, d_rc)) = plan.rc_banner {
            self.paint_banner(cv, b_rc, d_rc);
        }

        // 2. Card 1 (Connection Form) + Card 2 (Options) + Card 3 (Advanced Expander)
        cv.draw_card(plan.rc_conn_card, r_card, p.bg_card, p.border_card);
        cv.draw_card(plan.rc_opts_card, r_card, p.bg_card, p.border_card);

        let adv_fill = if self.hovered == Some(HotSpot::AccordionAdvanced) && !self.advanced_open {
            p.bg_card_hover
        } else {
            p.bg_card
        };
        cv.draw_card(plan.rc_adv_card, r_card, adv_fill, p.border_card);

        // Card 1 & 3 shared row dividers, labels, dropdowns, edits, and buttons
        for div in &plan.dividers {
            cv.draw_hline(div.x1, div.x2, div.y, p.border_divider);
        }
        for lbl in &plan.row_labels {
            cv.draw_text(
                lbl.rc,
                lbl.text,
                self.fonts.body,
                p.text_primary,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
        }
        for dd in &plan.dropdowns {
            cv.draw_dropdown_box(
                dd.box_rc,
                &dd.value_text,
                self.hovered == Some(dd.spot),
                true,
                self.fonts.body,
                p,
                d,
            );
        }
        for ep in &plan.edits {
            if !ep.visible {
                continue;
            }
            cv.draw_textbox_chrome(
                ep.box_rc,
                focused_hwnd == ep.hwnd && !ep.read_only,
                self.hovered == Some(HotSpot::InputBox(ep.hwnd))
                    || (ep.hwnd == self.ed_secret
                        && self.hovered == Some(HotSpot::BtnToggleSecretReveal)),
                !ep.read_only,
                p,
                d,
            );
        }
        if let Some(eye_rc) = plan.rc_secret_eye {
            cv.draw_password_eye_button(
                eye_rc,
                self.secret_revealed,
                self.hovered == Some(HotSpot::BtnToggleSecretReveal),
                self.pressed == Some(HotSpot::BtnToggleSecretReveal),
                p,
                d,
            );
        }
        // Small ':' separator between host and port boxes
        if matches!(
            cur_kind,
            ProfileBackendKind::Sftp
                | ProfileBackendKind::Ftp
                | ProfileBackendKind::Smb
                | ProfileBackendKind::Nfs
        ) {
            if let Some(port_ep) = plan.edits.iter().find(|e| e.hwnd == self.ed_port && e.visible) {
                cv.draw_text(
                    rect(
                        port_ep.box_rc.left - scale_dpi(10, d),
                        port_ep.box_rc.top,
                        scale_dpi(10, d),
                        port_ep.box_rc.bottom - port_ep.box_rc.top,
                    ),
                    ":",
                    self.fonts.body_bold,
                    p.text_secondary,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );
            }
        }
        for btn in &plan.buttons {
            if btn.spot == HotSpot::BtnDiscoverLan && self.mdns_busy {
                cv.draw_button(
                    btn.rc,
                    "",
                    ButtonStyle::Secondary,
                    false,
                    false,
                    false,
                    self.fonts.body,
                    p,
                    d,
                );
                let track = if p.is_dark {
                    Color::rgba(255, 255, 255, 28)
                } else {
                    Color::rgba(0, 0, 0, 24)
                };
                cv.draw_spinner_arc(
                    (btn.rc.left + scale_dpi(16, d)) as f32,
                    (btn.rc.top + btn.rc.bottom) as f32 * 0.5,
                    scale_dpi(6, d) as f32,
                    self.spinner_deg,
                    track,
                    p.accent_indicator,
                    scale_dpi(1, d).max(1) as f32 * 1.55,
                );
                cv.draw_text(
                    rect(
                        btn.rc.left + scale_dpi(27, d),
                        btn.rc.top,
                        (btn.rc.right - btn.rc.left - scale_dpi(31, d)).max(16),
                        btn.rc.bottom - btn.rc.top,
                    ),
                    &btn.label,
                    self.fonts.body,
                    p.text_secondary,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                );
            } else if !btn.icon.is_empty() {
                cv.draw_icon_text_button(
                    btn.rc,
                    btn.icon,
                    &btn.label,
                    btn.style,
                    self.hovered == Some(btn.spot),
                    self.pressed == Some(btn.spot),
                    btn.enabled,
                    &self.fonts,
                    btn.bold,
                    p,
                    d,
                );
            } else {
                cv.draw_button(
                    btn.rc,
                    &btn.label,
                    btn.style,
                    self.hovered == Some(btn.spot),
                    self.pressed == Some(btn.spot),
                    btn.enabled,
                    if btn.bold {
                        self.fonts.body_bold
                    } else {
                        self.fonts.body
                    },
                    p,
                    d,
                );
            }
        }

        // Card 2 contents: Auto-Mount [+ delay chip] | Read-Only Protection | Shared File Lock
        let oy = plan.rc_opts_card.top;
        let oh = plan.rc_opts_card.bottom - oy;
        cv.draw_text(
            rect(scale_dpi(34, d), oy, scale_dpi(160, d), oh),
            t("edit.opt.auto_mount"),
            self.fonts.body,
            p.text_primary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        cv.draw_toggle_switch(
            plan.rc_toggle_automount,
            self.val_automount,
            self.hovered == Some(HotSpot::ToggleAutoMount),
            true,
            p,
            d,
        );
        cv.draw_vline(
            scale_dpi(334, d),
            oy + scale_dpi(9, d),
            oy + oh - scale_dpi(9, d),
            p.border_divider,
        );
        cv.draw_text(
            rect(scale_dpi(346, d), oy, scale_dpi(144, d), oh),
            t("edit.opt.read_only"),
            self.fonts.body,
            p.text_primary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        cv.draw_toggle_switch(
            plan.rc_toggle_readonly,
            self.val_readonly,
            self.hovered == Some(HotSpot::ToggleReadOnly),
            true,
            p,
            d,
        );
        cv.draw_vline(
            scale_dpi(546, d),
            oy + scale_dpi(9, d),
            oy + oh - scale_dpi(9, d),
            p.border_divider,
        );
        let lock_enabled_ui = !self.val_readonly && cur_kind != ProfileBackendKind::HttpDir;
        cv.draw_text(
            rect(scale_dpi(558, d), oy, scale_dpi(112, d), oh),
            t("edit.opt.file_lock"),
            self.fonts.body,
            if lock_enabled_ui {
                p.text_primary
            } else {
                p.text_muted
            },
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        cv.draw_button(
            plan.rc_help_filelock,
            "?",
            ButtonStyle::Secondary,
            self.hovered == Some(HotSpot::BtnFileLockHelp),
            self.pressed == Some(HotSpot::BtnFileLockHelp),
            true,
            self.fonts.caption_bold,
            p,
            d,
        );
        cv.draw_toggle_switch(
            plan.rc_toggle_filelock,
            self.val_file_lock && lock_enabled_ui,
            self.hovered == Some(HotSpot::ToggleFileLock),
            lock_enabled_ui,
            p,
            d,
        );

        // Card 3 header & optional expanded controls
        cv.draw_text(
            rect(
                plan.rc_adv_header.left + scale_dpi(18, d),
                plan.rc_adv_header.top,
                scale_dpi(140, d),
                plan.rc_adv_header.bottom - plan.rc_adv_header.top,
            ),
            t("edit.adv.title"),
            self.fonts.body_bold,
            p.text_primary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        cv.draw_text(
            rect(
                scale_dpi(200, d),
                plan.rc_adv_header.top,
                scale_dpi(456, d),
                plan.rc_adv_header.bottom - plan.rc_adv_header.top,
            ),
            t("edit.adv.subtitle"),
            self.fonts.caption,
            p.text_secondary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        cv.draw_text(
            rect(
                plan.rc_adv_header.right - scale_dpi(84, d),
                plan.rc_adv_header.top,
                scale_dpi(48, d),
                plan.rc_adv_header.bottom - plan.rc_adv_header.top,
            ),
            if self.advanced_open {
                t("edit.adv.collapse")
            } else {
                t("edit.adv.expand")
            },
            self.fonts.caption_bold,
            p.accent_indicator,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );
        cv.draw_chevron(
            (plan.rc_adv_header.right - scale_dpi(20, d)) as f32,
            ((plan.rc_adv_header.top + plan.rc_adv_header.bottom) as f32) * 0.5,
            scale_dpi(4, d).max(3) as f32,
            self.advanced_open,
            p.accent_indicator,
            scale_dpi(1, d).max(1) as f32 * 1.4,
        );

        if self.advanced_open {
            if let Some((opt_title, toggle_rc, help_rc)) = plan.adv_opt_switch {
                cv.draw_text(
                    rect(
                        scale_dpi(434, d),
                        toggle_rc.top - scale_dpi(4, d),
                        scale_dpi(224, d),
                        scale_dpi(28, d),
                    ),
                    opt_title,
                    self.fonts.body,
                    p.text_primary,
                    DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
                );
                cv.draw_button(
                    help_rc,
                    "?",
                    ButtonStyle::Secondary,
                    self.hovered == Some(HotSpot::BtnBackendOptHelp),
                    self.pressed == Some(HotSpot::BtnBackendOptHelp),
                    true,
                    self.fonts.caption_bold,
                    p,
                    d,
                );
                cv.draw_toggle_switch(
                    toggle_rc,
                    self.val_backend_opt,
                    self.hovered == Some(HotSpot::ToggleBackendOpt),
                    true,
                    p,
                    d,
                );
            }
            if let Some(dc_toggle_rc) = plan.adv_disk_cache_toggle {
                cv.draw_toggle_switch(
                    dc_toggle_rc,
                    self.val_use_disk_cache,
                    self.hovered == Some(HotSpot::ToggleDiskCache),
                    true,
                    p,
                    d,
                );
            }
            for &(tag, tag_rc) in &plan.adv_inline_tags {
                cv.draw_text(
                    tag_rc,
                    tag,
                    self.fonts.caption,
                    p.text_secondary,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                );
            }
        }

        // 3. Fixed Bottom Action Bar
        cv.draw_hline(
            0,
            scale_dpi(CLIENT_W, d),
            scale_dpi(558, d) + self.extra_height_px(),
            p.border_divider,
        );

        for btn in &plan.footer_buttons {
            if !btn.icon.is_empty() {
                cv.draw_icon_text_button(
                    btn.rc,
                    btn.icon,
                    &btn.label,
                    btn.style,
                    self.hovered == Some(btn.spot),
                    self.pressed == Some(btn.spot),
                    btn.enabled,
                    &self.fonts,
                    btn.bold,
                    p,
                    d,
                );
            } else {
                cv.draw_button(
                    btn.rc,
                    &btn.label,
                    btn.style,
                    self.hovered == Some(btn.spot),
                    self.pressed == Some(btn.spot),
                    btn.enabled,
                    if btn.bold {
                        self.fonts.body_bold
                    } else {
                        self.fonts.body
                    },
                    p,
                    d,
                );
            }
        }
    }

    // ─── Dropdown Popup & Interaction Dispatch ────────────────────────────

    fn run_popup_menu(
        &mut self,
        hwnd: isize,
        anchor_screen_pt: POINT,
        entries: &[PopupMenuEntry],
        min_width_px: i32,
    ) -> Option<usize> {
        let _ = self.dismiss_tooltip();
        let d = self.effective_dpi();
        self.popup_menu_open = true;
        let chosen = show_fluent_popup_menu(
            hwnd,
            anchor_screen_pt,
            entries,
            PopupMenuConfig {
                min_width_px,
                align_bottom: false,
            },
            d,
        );
        self.popup_menu_open = false;
        self.hovered = None;
        self.pressed = None;
        unsafe {
            InvalidateRect(hwnd, core::ptr::null(), 0);
        }
        chosen
    }

    fn show_dashboard_tools_menu(&mut self, hwnd: isize) {
        let d = self.effective_dpi();
        let plan = self.compute_dashboard_layout();
        let mounted_cnt = self
            .rows
            .iter()
            .filter(|(_, s)| matches!(s, MountState::Mounted { .. }))
            .count();
        let waiting_cnt = self
            .rows
            .iter()
            .filter(|(_, s)| matches!(s, MountState::Waiting { .. }))
            .count();
        let connectable_cnt = self
            .rows
            .iter()
            .filter(|(_, s)| {
                matches!(
                    s,
                    MountState::Stopped | MountState::Error(_) | MountState::Waiting { .. }
                )
            })
            .count();

        let cur_owner = self.manager.effective_lock_owner_label();
        let entries = vec![
            PopupMenuEntry::item(10, t("dash.tools.connect_all"))
                .with_icon(ICON_PLAY)
                .with_enabled(connectable_cnt > 0),
            PopupMenuEntry::item(11, t("dash.tools.disconnect_all"))
                .with_icon(ICON_STOP)
                .with_enabled(mounted_cnt > 0 || waiting_cnt > 0),
            PopupMenuEntry::item(12, t("dash.tools.refresh_all"))
                .with_icon(ICON_SYNC)
                .with_enabled(mounted_cnt > 0),
            PopupMenuEntry::Separator,
            PopupMenuEntry::item(5, t("dash.tools.disk_cache")).with_icon(ICON_HARD_DRIVE),
            PopupMenuEntry::item(4, t("dash.tools.activity_log")).with_icon(ICON_INFO),
            PopupMenuEntry::Separator,
            PopupMenuEntry::item(1, t("dash.tools.export")).with_icon(ICON_COPY),
            PopupMenuEntry::item(2, t("dash.tools.import")).with_icon(ICON_FOLDER_OPEN),
            PopupMenuEntry::Separator,
            PopupMenuEntry::item(
                3,
                tf("dash.tools.lock_name", &[("owner", cur_owner.as_str())]),
            )
            .with_icon(ICON_LOCK),
        ];

        let mut pt = POINT {
            x: plan.rc_btn_tools.left,
            y: plan.rc_btn_tools.bottom + scale_dpi(3, d),
        };
        unsafe {
            ClientToScreen(hwnd, &mut pt);
        }
        let chosen = self
            .run_popup_menu(hwnd, pt, &entries, scale_dpi(220, d))
            .unwrap_or(0);

        match chosen {
            10 => {
                if is_winfsp_missing() {
                    prompt_winfsp_install_guide(hwnd);
                } else {
                    self.banner = None;
                    let _ = self.manager.connect_all_stopped_async();
                    self.sync_spinner_timer();
                }
            }
            11 => {
                let _ = self.manager.disconnect_all_mounted_async();
                self.sync_spinner_timer();
            }
            12 => {
                let refreshed = self.manager.refresh_all_mounted_caches();
                if refreshed > 0 {
                    self.set_banner(
                        BannerKind::Success,
                        tf("banner.cache_refreshed_all", &[("count", &refreshed.to_string())]),
                        6,
                    );
                }
            }
            5 => {
                show_disk_cache_window(self.manager.clone(), hwnd, self.app_icon);
            }
            4 => {
                show_activity_log_window(self.manager.clone(), hwnd, self.app_icon);
            }
            1 => {
                if self.rows.is_empty() {
                    self.set_banner(BannerKind::Warning, t("banner.export_empty"), 6);
                    return;
                }
                if let Some(path) = pick_save_json_file(
                    hwnd,
                    t("modal.export_profiles_title"),
                    "velomount-profiles.json",
                ) {
                    match self.manager.export_profiles_to_file(&path) {
                        Ok(n) => self.set_banner(
                            BannerKind::Success,
                            tf("banner.export_success", &[("count", &n.to_string())]),
                            8,
                        ),
                        Err(e) => self.set_banner(
                            BannerKind::Error,
                            tf("banner.export_failed", &[("error", e.as_str())]),
                            10,
                        ),
                    }
                }
            }
            2 => {
                if let Some(path) = pick_open_json_file(hwnd, t("modal.import_profiles_title")) {
                    match self.manager.import_profiles_from_file(&path) {
                        Ok(0) => self.set_banner(BannerKind::Warning, t("banner.import_empty"), 6),
                        Ok(n) => {
                            self.rows = self.manager.snapshot();
                            self.set_banner(
                                BannerKind::Success,
                                tf("banner.import_success", &[("count", &n.to_string())]),
                                10,
                            );
                        }
                        Err(e) => self.set_banner(
                            BannerKind::Error,
                            tf("banner.import_failed", &[("error", e.as_str())]),
                            10,
                        ),
                    }
                }
            }
            3 => {
                let current_custom = self.manager.lock_owner_name();
                if let Some(new_name) = prompt_text_modal(
                    hwnd,
                    self.app_icon,
                    t("modal.lock_owner_title"),
                    t("modal.lock_owner_hint"),
                    &current_custom,
                ) {
                    let trimmed = new_name.trim().to_string();
                    match self.manager.set_lock_owner_name(&trimmed) {
                        Ok(()) => {
                            if trimmed.is_empty() {
                                let fallback = self.manager.effective_lock_owner_label();
                                self.set_banner(
                                    BannerKind::Success,
                                    tf("banner.lock_owner_reset", &[("owner", fallback.as_str())]),
                                    8,
                                );
                            } else {
                                self.set_banner(
                                    BannerKind::Success,
                                    tf("banner.lock_owner_saved", &[("owner", trimmed.as_str())]),
                                    8,
                                );
                            }
                        }
                        Err(e) => self.set_banner(BannerKind::Error, e, 10),
                    }
                }
            }
            _ => {}
        }
    }

    fn show_card_context_menu(&mut self, hwnd: isize, idx: usize, screen_pt: POINT) {
        let Some((prof, st)) = self.rows.get(idx).cloned() else {
            return;
        };
        let _ = self.dismiss_tooltip();
        self.selected_row = Some(idx);
        unsafe {
            InvalidateRect(hwnd, core::ptr::null(), 0);
        }

        let d = self.effective_dpi();
        let total_rows = self.rows.len();
        let is_mounted = matches!(st, MountState::Mounted { .. });
        let is_busy = matches!(st, MountState::Connecting | MountState::Unmounting);
        let can_up = idx > 0;
        let can_down = idx + 1 < total_rows;

        // Menu IDs:
        // 1: Open in Explorer, 2: Connect/Disconnect, 3: Refresh Cache, 4: Manage Locks,
        // 5: Settings, 6: Duplicate, 7: Move Up, 8: Move Down, 9: Delete, 10: Volume Capacity,
        // 11: Cancel Pending Auto-Connect Wait
        let mut entries = Vec::with_capacity(14);
        if let MountState::Mounted { ref drive } = st {
            entries.push(
                PopupMenuEntry::item(
                    1,
                    tf("dash.ctx.open_explorer", &[("drive", drive.as_str())]),
                )
                .with_icon(ICON_FOLDER_OPEN),
            );
            entries.push(
                PopupMenuEntry::item(2, t("dash.ctx.disconnect")).with_icon(ICON_STOP),
            );
            entries.push(PopupMenuEntry::Separator);
            entries.push(
                PopupMenuEntry::item(3, t("dash.ctx.refresh_cache")).with_icon(ICON_SYNC),
            );
            entries.push(
                PopupMenuEntry::item(10, t("dash.ctx.volume_info")).with_icon(ICON_HARD_DRIVE),
            );
            if prof.file_lock_enabled {
                let lock_cnt = self.manager.profile_active_locks(&prof.id).len();
                entries.push(
                    PopupMenuEntry::item(
                        4,
                        tf("dash.ctx.manage_locks", &[("count", &lock_cnt.to_string())]),
                    )
                    .with_icon(ICON_LOCK),
                );
            }
            entries.push(PopupMenuEntry::Separator);
        } else if matches!(st, MountState::Waiting { .. }) {
            entries.push(
                PopupMenuEntry::item(2, t("dash.ctx.connect_now")).with_icon(ICON_PLAY),
            );
            entries.push(
                PopupMenuEntry::item(11, t("dash.ctx.cancel_wait")).with_icon(ICON_CLOSE),
            );
            entries.push(PopupMenuEntry::Separator);
        } else if is_busy {
            entries.push(PopupMenuEntry::item(0, t("dash.btn_busy")).with_enabled(false));
            entries.push(PopupMenuEntry::Separator);
        } else {
            entries.push(PopupMenuEntry::item(2, t("dash.ctx.connect")).with_icon(ICON_PLAY));
            entries.push(PopupMenuEntry::Separator);
        }

        entries.push(PopupMenuEntry::item(5, t("dash.ctx.edit")).with_icon(ICON_SETTINGS));
        entries.push(PopupMenuEntry::item(6, t("dash.ctx.duplicate")).with_icon(ICON_COPY));
        entries.push(PopupMenuEntry::Separator);
        entries.push(PopupMenuEntry::item(7, t("dash.ctx.move_up")).with_enabled(can_up));
        entries.push(PopupMenuEntry::item(8, t("dash.ctx.move_down")).with_enabled(can_down));
        entries.push(PopupMenuEntry::Separator);
        entries.push(
            PopupMenuEntry::item(9, t("dash.ctx.delete"))
                .with_icon(ICON_DELETE)
                .with_enabled(!is_mounted && !is_busy)
                .with_danger(true),
        );

        let chosen = self
            .run_popup_menu(hwnd, screen_pt, &entries, scale_dpi(204, d))
            .unwrap_or(0);

        match chosen {
            1 => {
                if let Some(drv) = st.mounted_drive() {
                    shell_open(&format!("{drv}\\"));
                }
            }
            2 => {
                self.handle_hotspot_click(hwnd, HotSpot::DashRowMount(idx));
            }
            3 => {
                if let Some(drv) = st.mounted_drive() {
                    if self.manager.refresh_profile_caches(&prof.id) {
                        self.set_banner(
                            BannerKind::Success,
                            tf(
                                "banner.cache_refreshed_one",
                                &[("name", prof.name.as_str()), ("drive", drv)],
                            ),
                            6,
                        );
                    }
                }
            }
            4 => {
                if let Some(unlocked) = prompt_manage_profile_locks_modal(
                    hwnd,
                    &self.manager,
                    &prof.id,
                    &prof.name,
                ) {
                    self.set_banner(
                        BannerKind::Success,
                        tf(
                            "banner.locks_unlocked",
                            &[
                                ("name", prof.name.as_str()),
                                ("count", &unlocked.to_string()),
                            ],
                        ),
                        6,
                    );
                }
            }
            10 => {
                if let Some(drv) = st.mounted_drive() {
                    prompt_show_profile_volumes_modal(
                        hwnd,
                        &self.manager,
                        &prof.id,
                        &prof.name,
                        drv,
                    );
                }
            }
            11 => {
                let _ = self.manager.cancel_pending_auto_mount(&prof.id);
                self.rows = self.manager.snapshot();
                self.sync_spinner_timer();
                unsafe {
                    InvalidateRect(hwnd, core::ptr::null(), 0);
                }
            }
            5 => {
                self.enter_edit_profile(prof, false);
            }
            6 => match self.manager.duplicate_profile(&prof.id) {
                Ok(_) => {
                    self.rows = self.manager.snapshot();
                    let new_idx = self.rows.len().saturating_sub(1);
                    self.selected_row = Some(new_idx);
                    self.ensure_row_visible(new_idx);
                    self.set_banner(
                        BannerKind::Success,
                        tf("banner.profile_duplicated_dash", &[("name", prof.name.as_str())]),
                        6,
                    );
                }
                Err(e) => self.set_banner(BannerKind::Error, e, 10),
            },
            7 => {
                self.move_row_by_delta(hwnd, idx, -1);
            }
            8 => {
                self.move_row_by_delta(hwnd, idx, 1);
            }
            9 => {
                self.handle_hotspot_click(hwnd, HotSpot::DashRowDelete(idx));
            }
            _ => {}
        }
    }

    fn move_row_by_delta(&mut self, hwnd: isize, idx: usize, delta: isize) {
        let Some((prof, _)) = self.rows.get(idx) else {
            return;
        };
        let pid = prof.id.clone();
        match self.manager.move_profile_by_id(&pid, delta) {
            Ok(Some(new_idx)) => {
                self.rows = self.manager.snapshot();
                self.selected_row = Some(new_idx);
                self.ensure_row_visible(new_idx);
                unsafe {
                    InvalidateRect(hwnd, core::ptr::null(), 0);
                }
            }
            Ok(None) => {}
            Err(e) => self.set_banner(BannerKind::Error, e, 10),
        }
    }

    fn compute_drop_slot(&self, y: i32) -> usize {
        let plan = self.compute_dashboard_layout();
        for row in &plan.rows {
            let mid_y = (row.card_rc.top + row.card_rc.bottom) / 2;
            if y < mid_y {
                return row.idx;
            }
        }
        plan.rows.len()
    }

    fn resolve_tooltip(&self, x: i32, y: i32) -> Option<(TooltipKey, RECT, String)> {
        let d = self.effective_dpi();
        match self.view {
            ViewMode::Dashboard => {
                let plan = self.compute_dashboard_layout();
                if pt_in_rect(plan.rc_btn_add, x, y) {
                    return Some((
                        TooltipKey::Hot(HotSpot::DashAddDrive),
                        plan.rc_btn_add,
                        String::from(t("tip.dash.add")),
                    ));
                }
                if pt_in_rect(plan.rc_btn_tools, x, y) {
                    return Some((
                        TooltipKey::Hot(HotSpot::DashTools),
                        plan.rc_btn_tools,
                        String::from(t("tip.dash.tools")),
                    ));
                }
                if pt_in_rect(plan.rc_btn_feedback, x, y) {
                    return Some((
                        TooltipKey::Hot(HotSpot::DashOpenFeedback),
                        plan.rc_btn_feedback,
                        String::from(t("tip.dash.feedback")),
                    ));
                }
                if pt_in_rect(plan.rc_btn_about, x, y) {
                    return Some((
                        TooltipKey::Hot(HotSpot::DashOpenAbout),
                        plan.rc_btn_about,
                        String::from(t("tip.dash.about")),
                    ));
                }
                if pt_in_rect(plan.rc_list_clip, x, y) {
                    for row in &plan.rows {
                        if !pt_in_rect(row.card_rc, x, y) {
                            continue;
                        }
                        let (prof, st) = &self.rows[row.idx];
                        let is_mounted = matches!(st, MountState::Mounted { .. });
                        let is_busy = matches!(st, MountState::Connecting | MountState::Unmounting);
                        if is_mounted && pt_in_rect(row.vol_widget_rc, x, y) {
                            if let Some(rep) = self.manager.profile_cached_volume_space(&prof.id) {
                                if !rep.volumes.is_empty() {
                                    let bar_idx = hit_test_volume_bar_index(
                                        row.vol_widget_rc,
                                        rep.volumes.len(),
                                        x,
                                        y,
                                        d,
                                    );
                                    let tip = format_volume_space_tooltip(&rep, bar_idx);
                                    return Some((
                                        TooltipKey::Hot(HotSpot::DashRowVolumeBar(
                                            row.idx, bar_idx,
                                        )),
                                        row.vol_widget_rc,
                                        tip,
                                    ));
                                }
                            }
                        }
                        if !is_busy && pt_in_rect(row.btn_mount, x, y) {
                            let tip = if let Some(drv) = st.mounted_drive() {
                                tf("tip.dash.disconnect", &[("drive", drv)])
                            } else if matches!(st, MountState::Waiting { .. }) {
                                String::from(t("tip.dash.connect_now"))
                            } else {
                                String::from(t("tip.dash.connect"))
                            };
                            return Some((
                                TooltipKey::Hot(HotSpot::DashRowMount(row.idx)),
                                row.btn_mount,
                                tip,
                            ));
                        }
                        if pt_in_rect(row.btn_explore, x, y) {
                            return if let Some(drv) = st.mounted_drive() {
                                Some((
                                    TooltipKey::Hot(HotSpot::DashRowExplore(row.idx)),
                                    row.btn_explore,
                                    tf("tip.dash.open", &[("drive", drv)]),
                                ))
                            } else {
                                Some((
                                    TooltipKey::DisabledExplore(row.idx),
                                    row.btn_explore,
                                    String::from(t("tip.dash.open_disabled")),
                                ))
                            };
                        }
                        if pt_in_rect(row.btn_edit, x, y) {
                            return Some((
                                TooltipKey::Hot(HotSpot::DashRowEdit(row.idx)),
                                row.btn_edit,
                                String::from(t("tip.dash.edit")),
                            ));
                        }
                        if pt_in_rect(row.btn_delete, x, y) {
                            return if !is_mounted && !is_busy {
                                Some((
                                    TooltipKey::Hot(HotSpot::DashRowDelete(row.idx)),
                                    row.btn_delete,
                                    String::from(t("tip.dash.delete")),
                                ))
                            } else {
                                Some((
                                    TooltipKey::DisabledDelete(row.idx),
                                    row.btn_delete,
                                    String::from(t("tip.dash.delete_disabled")),
                                ))
                            };
                        }

                        let title_rc = rect(
                            row.card_rc.left + scale_dpi(120, d),
                            row.card_rc.top + scale_dpi(11, d),
                            scale_dpi(348, d),
                            scale_dpi(24, d),
                        );
                        let title_str = if prof.read_only {
                            format!("{}  [{}]", prof.name, t("common.read_only_tag"))
                        } else {
                            prof.name.clone()
                        };
                        if pt_in_rect(title_rc, x, y)
                            && measure_singleline_text_px(&title_str, self.fonts.section)
                                > (title_rc.right - title_rc.left)
                        {
                            return Some((TooltipKey::RowTitle(row.idx), title_rc, title_str));
                        }

                        let sub_rc = rect(
                            row.card_rc.left + scale_dpi(70, d),
                            row.card_rc.top + scale_dpi(39, d),
                            scale_dpi(400, d),
                            scale_dpi(20, d),
                        );
                        if pt_in_rect(sub_rc, x, y) {
                            if let MountState::Error(err) = st {
                                return Some((
                                    TooltipKey::RowStatus(row.idx),
                                    sub_rc,
                                    tf("dash.status_error", &[("error", err.as_str())]),
                                ));
                            }
                            let ep = format_profile_endpoint_summary(prof);
                            let sub_line = match st {
                                MountState::Mounted { .. } => {
                                    self.format_mounted_card_status(prof, &ep).0
                                }
                                MountState::Waiting {
                                    remaining_secs,
                                    retry_attempt,
                                } => format_waiting_subtitle(&ep, *remaining_secs, *retry_attempt),
                                MountState::Connecting => {
                                    tf("dash.status_connecting", &[("endpoint", ep.as_str())])
                                }
                                MountState::Unmounting => {
                                    tf("dash.status_unmounting", &[("endpoint", ep.as_str())])
                                }
                                MountState::Error(_) | MountState::Stopped => ep,
                            };
                            if measure_singleline_text_px(&sub_line, self.fonts.caption)
                                > (sub_rc.right - sub_rc.left)
                            {
                                return Some((TooltipKey::RowStatus(row.idx), sub_rc, sub_line));
                            }
                        }
                    }
                }
                if pt_in_rect(plan.rc_toggle_notifs, x, y) || pt_in_rect(plan.rc_notif_label, x, y) {
                    return Some((
                        TooltipKey::Hot(HotSpot::ToggleNotifications),
                        plan.rc_toggle_notifs,
                        String::from(t("tip.dash.notifications")),
                    ));
                }
                None
            }
            ViewMode::EditProfile { is_new } => {
                let plan = self.compute_edit_layout(is_new);
                if let Some(disc_btn) =
                    plan.buttons.iter().find(|b| b.spot == HotSpot::BtnDiscoverLan)
                {
                    if pt_in_rect(disc_btn.rc, x, y) {
                        return Some((
                            TooltipKey::Hot(HotSpot::BtnDiscoverLan),
                            disc_btn.rc,
                            String::from(t("tip.edit.discover_lan")),
                        ));
                    }
                }
                if let Some(eye_rc) = plan.rc_secret_eye {
                    if pt_in_rect(eye_rc, x, y) {
                        let tip_txt = if self.secret_revealed {
                            t("tip.edit.hide_secret")
                        } else {
                            t("tip.edit.show_secret")
                        };
                        return Some((
                            TooltipKey::Hot(HotSpot::BtnToggleSecretReveal),
                            eye_rc,
                            String::from(tip_txt),
                        ));
                    }
                }
                if self.current_backend() != ProfileBackendKind::LocalFolder {
                    if let Some(browse_btn) =
                        plan.buttons.iter().find(|b| b.spot == HotSpot::BtnBrowseRoot)
                    {
                        if pt_in_rect(browse_btn.rc, x, y) {
                            return Some((
                                TooltipKey::Hot(HotSpot::BtnBrowseRoot),
                                browse_btn.rc,
                                String::from(t("tip.edit.browse_remote")),
                            ));
                        }
                    }
                }
                if let Some(mode_dd) = plan
                    .dropdowns
                    .iter()
                    .find(|dd| dd.spot == HotSpot::DropMountMode)
                {
                    if pt_in_rect(mode_dd.box_rc, x, y) {
                        return Some((
                            TooltipKey::Hot(HotSpot::DropMountMode),
                            mode_dd.box_rc,
                            String::from(t("tip.edit.mount_mode")),
                        ));
                    }
                }
                if let Some(delay_dd) = plan
                    .dropdowns
                    .iter()
                    .find(|dd| dd.spot == HotSpot::DropAutoMountDelay)
                {
                    if pt_in_rect(delay_dd.box_rc, x, y) {
                        return Some((
                            TooltipKey::Hot(HotSpot::DropAutoMountDelay),
                            delay_dd.box_rc,
                            String::from(t("tip.edit.auto_mount_delay")),
                        ));
                    }
                }
                if pt_in_rect(plan.rc_help_filelock, x, y) {
                    return Some((
                        TooltipKey::Hot(HotSpot::BtnFileLockHelp),
                        plan.rc_help_filelock,
                        String::from(t("tip.edit.file_lock_help")),
                    ));
                }
                if let Some((_, _, help_rc)) = plan.adv_opt_switch {
                    if pt_in_rect(help_rc, x, y) {
                        let (_, short, _) = backend_opt_help_copy(self.current_backend());
                        if !short.is_empty() {
                            return Some((
                                TooltipKey::Hot(HotSpot::BtnBackendOptHelp),
                                help_rc,
                                String::from(short),
                            ));
                        }
                    }
                }
                None
            }
        }
    }

    fn update_hover_tooltip(&mut self, hwnd: isize, x: i32, y: i32) {
        self.last_mouse_pt = (x, y);
        if self.dash_drag.is_some() || !self.window_active {
            let _ = self.dismiss_tooltip();
            return;
        }
        match self.resolve_tooltip(x, y) {
            Some((key, anchor_rc, text)) => {
                let mut show_immediately = false;
                if let Some(ref mut cur) = self.tooltip {
                    if cur.key == key {
                        return;
                    }
                    let already_vis = cur.visible;
                    *cur = ActiveTooltip {
                        key,
                        anchor_rc,
                        text,
                        visible: already_vis,
                    };
                    if already_vis {
                        show_immediately = true;
                    } else if hwnd != 0 {
                        unsafe {
                            SetTimer(hwnd, TIMER_TOOLTIP_DELAY, 320, core::ptr::null());
                        }
                    }
                } else {
                    self.tooltip = Some(ActiveTooltip {
                        key,
                        anchor_rc,
                        text,
                        visible: false,
                    });
                    if hwnd != 0 {
                        unsafe {
                            SetTimer(hwnd, TIMER_TOOLTIP_DELAY, 320, core::ptr::null());
                        }
                    }
                }
                if show_immediately {
                    self.present_tooltip_popup();
                }
            }
            None => {
                let _ = self.dismiss_tooltip();
            }
        }
    }

    fn handle_dashboard_key(&mut self, hwnd: isize, vk: usize) -> bool {
        let ctrl_down = (unsafe { GetKeyState(VK_CONTROL) } as u16 & 0x8000) != 0;
        let alt_down = (unsafe { GetKeyState(VK_MENU) } as u16 & 0x8000) != 0;

        if ctrl_down && vk == VK_N {
            self.enter_edit_profile(DriveProfile::default(), true);
            return true;
        }

        if vk == VK_F5 {
            if let Some(idx) = self.selected_row {
                if let Some((prof, MountState::Mounted { drive })) = self.rows.get(idx).cloned() {
                    if self.manager.refresh_profile_caches(&prof.id) {
                        self.set_banner(
                            BannerKind::Success,
                            tf(
                                "banner.cache_refreshed_one",
                                &[("name", prof.name.as_str()), ("drive", drive.as_str())],
                            ),
                            6,
                        );
                    }
                    return true;
                }
            }
            let refreshed = self.manager.refresh_all_mounted_caches();
            if refreshed > 0 {
                self.set_banner(
                    BannerKind::Success,
                    tf("banner.cache_refreshed_all", &[("count", &refreshed.to_string())]),
                    6,
                );
            }
            return true;
        }

        if alt_down && (vk == VK_UP || vk == VK_DOWN) {
            if let Some(idx) = self.selected_row {
                let delta = if vk == VK_UP { -1 } else { 1 };
                self.move_row_by_delta(hwnd, idx, delta);
            }
            return true;
        }

        let count = self.rows.len();
        match vk {
            VK_UP | VK_DOWN | VK_HOME | VK_END | VK_PRIOR | VK_NEXT => {
                if count == 0 {
                    return true;
                }
                let next_idx = match (self.selected_row, vk) {
                    (_, VK_HOME) => 0,
                    (_, VK_END) => count - 1,
                    (None, VK_UP) => count - 1,
                    (None, _) => 0,
                    (Some(cur), VK_UP) => cur.saturating_sub(1),
                    (Some(cur), VK_DOWN) => (cur + 1).min(count - 1),
                    (Some(cur), VK_PRIOR) => cur.saturating_sub(5),
                    (Some(cur), VK_NEXT) => (cur + 5).min(count - 1),
                    (Some(cur), _) => cur,
                };
                if self.selected_row != Some(next_idx) {
                    let _ = self.dismiss_tooltip();
                    self.selected_row = Some(next_idx);
                    self.ensure_row_visible(next_idx);
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                }
                true
            }
            VK_RETURN => {
                if count == 0 {
                    self.enter_edit_profile(DriveProfile::default(), true);
                    return true;
                }
                let idx = self.selected_row.unwrap_or(0).min(count - 1);
                self.selected_row = Some(idx);
                if let Some((_, st)) = self.rows.get(idx).cloned() {
                    if let Some(drv) = st.mounted_drive() {
                        shell_open(&format!("{drv}\\"));
                    } else if matches!(
                        st,
                        MountState::Stopped | MountState::Error(_) | MountState::Waiting { .. }
                    ) {
                        self.handle_hotspot_click(hwnd, HotSpot::DashRowMount(idx));
                    }
                }
                true
            }
            VK_SPACE => {
                if count > 0 {
                    let idx = self.selected_row.unwrap_or(0).min(count - 1);
                    self.selected_row = Some(idx);
                    self.handle_hotspot_click(hwnd, HotSpot::DashRowMount(idx));
                }
                true
            }
            VK_DELETE => {
                if let Some(idx) = self.selected_row {
                    if let Some((_, st)) = self.rows.get(idx) {
                        if matches!(
                            st,
                            MountState::Stopped
                                | MountState::Error(_)
                                | MountState::Waiting { .. }
                        ) {
                            self.handle_hotspot_click(hwnd, HotSpot::DashRowDelete(idx));
                        }
                    }
                }
                true
            }
            _ => false,
        }
    }

    fn open_dropdown_menu(
        &mut self,
        hwnd: isize,
        box_rc: RECT,
        items: &[&str],
        current: usize,
        with_backend_badges: bool,
    ) -> Option<usize> {
        let entries: Vec<PopupMenuEntry> = items
            .iter()
            .enumerate()
            .map(|(i, &label)| {
                let mut item = PopupMenuEntry::item(100 + i, label).with_checked(i == current);
                if with_backend_badges {
                    item = item.with_protocol_icon(icon_index_for_backend_kind(
                        index_to_backend_kind(i),
                    ));
                }
                item
            })
            .collect();

        let d = self.effective_dpi();
        let mut pt = POINT {
            x: box_rc.left,
            y: box_rc.bottom + scale_dpi(3, d),
        };
        unsafe {
            ClientToScreen(hwnd, &mut pt);
        }
        let min_w = (box_rc.right - box_rc.left).max(scale_dpi(120, d));
        let chosen = self.run_popup_menu(hwnd, pt, &entries, min_w)?;
        if chosen >= 100 && (chosen - 100) < items.len() {
            Some(chosen - 100)
        } else {
            None
        }
    }

    fn precheck_remote_browse_ready(&self, p: &DriveProfile) -> Result<(), (isize, String)> {
        match p.backend_kind {
            ProfileBackendKind::Sftp => {
                if p.sftp_host.trim().is_empty() {
                    return Err((self.ed_host, String::from(t("err.sftp_host_user_required"))));
                }
                if p.sftp_user.trim().is_empty() {
                    return Err((self.ed_user, String::from(t("err.sftp_host_user_required"))));
                }
                if p.sftp_auth_kind == SftpAuthKind::Password && !p.has_saved_secret() {
                    return Err((self.ed_secret, String::from(t("err.sftp_password_required"))));
                }
            }
            ProfileBackendKind::Ftp => {
                if p.ftp_host.trim().is_empty() {
                    return Err((self.ed_host, String::from(t("err.ftp_host_required"))));
                }
            }
            ProfileBackendKind::WebDav => {
                if p.webdav_endpoint.trim().is_empty() {
                    return Err((self.ed_host, String::from(t("err.webdav_url_required"))));
                }
            }
            ProfileBackendKind::Smb => {
                if p.smb_host.trim().is_empty() {
                    return Err((self.ed_host, String::from(t("err.smb_host_share_required"))));
                }
                if p.smb_share.trim().is_empty() {
                    return Err((
                        self.ed_keypath,
                        String::from(t("err.smb_host_share_required")),
                    ));
                }
                if p.smb_user.trim().is_empty() {
                    return Err((self.ed_user, String::from(t("err.smb_user_required"))));
                }
            }
            ProfileBackendKind::Nfs => {
                if p.nfs_host.trim().is_empty() {
                    return Err((self.ed_host, String::from(t("err.nfs_host_required"))));
                }
                if p.remote_root.trim().is_empty() || p.remote_root.trim() == "/" {
                    return Err((
                        self.ed_path_or_root,
                        String::from(t("err.nfs_export_required")),
                    ));
                }
            }
            ProfileBackendKind::HttpDir => {
                if p.http_endpoint.trim().is_empty() {
                    return Err((self.ed_host, String::from(t("err.http_url_required"))));
                }
            }
            ProfileBackendKind::S3 => {
                if p.s3_bucket.trim().is_empty() {
                    return Err((self.ed_user, String::from(t("err.s3_bucket_required"))));
                }
            }
            ProfileBackendKind::GoogleDrive => {
                if !p.has_saved_secret() && !p.has_saved_oauth_refresh_token() {
                    return Err((0, String::from(t("err.gdrive_token_required"))));
                }
            }
            ProfileBackendKind::OneDrive => {
                if !p.has_saved_secret() && !p.has_saved_oauth_refresh_token() {
                    return Err((0, String::from(t("err.onedrive_token_required"))));
                }
            }
            ProfileBackendKind::Dropbox => {
                if !p.has_saved_secret() && !p.has_saved_oauth_refresh_token() {
                    return Err((0, String::from(t("err.dropbox_token_required"))));
                }
            }
            ProfileBackendKind::LocalFolder => {}
        }
        Ok(())
    }

    fn handle_hotspot_click(&mut self, hwnd: isize, spot: HotSpot) {
        match spot {
            HotSpot::CaptionMinimize => unsafe {
                ShowWindow(hwnd, SW_MINIMIZE);
            },
            HotSpot::CaptionClose => unsafe {
                let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
            },
            HotSpot::InputBox(ed_hwnd) => unsafe {
                SetFocus(ed_hwnd);
            },
            HotSpot::DismissBanner => {
                self.banner = None;
                self.sync_edit_controls();
            }

            // ─── Dashboard Actions ───────────────────────────────────────
            HotSpot::DashAddDrive | HotSpot::DashEmptyAddDrive => {
                self.enter_edit_profile(DriveProfile::default(), true);
            }
            HotSpot::DashTools => {
                self.show_dashboard_tools_menu(hwnd);
            }
            HotSpot::DashOpenFeedback => {
                shell_open(VELOMOUNT_FEEDBACK_URL);
            }
            HotSpot::DashOpenAbout => {
                show_about_window(hwnd, self.app_icon);
            }
            HotSpot::DashRowBody(idx) => {
                self.selected_row = Some(idx);
            }
            HotSpot::DashRowVolumeBar(idx, _) => {
                self.selected_row = Some(idx);
                if let Some((prof, st)) = self.rows.get(idx).cloned() {
                    if let Some(drv) = st.mounted_drive() {
                        prompt_show_profile_volumes_modal(
                            hwnd,
                            &self.manager,
                            &prof.id,
                            &prof.name,
                            drv,
                        );
                    }
                }
            }
            HotSpot::DashScrollThumb | HotSpot::DashScrollTrack => {}
            HotSpot::DashRowMount(idx) => {
                self.selected_row = Some(idx);
                if let Some((prof, st)) = self.rows.get(idx).cloned() {
                    if matches!(st, MountState::Mounted { .. }) {
                        self.manager.start_unmount_async(&prof.id);
                        self.sync_spinner_timer();
                    } else if is_winfsp_missing() {
                        prompt_winfsp_install_guide(hwnd);
                    } else {
                        self.banner = None;
                        self.manager.start_mount_async(&prof.id);
                        self.sync_spinner_timer();
                    }
                }
            }
            HotSpot::DashRowExplore(idx) => {
                self.selected_row = Some(idx);
                if let Some((_, st)) = self.rows.get(idx) {
                    if let Some(drv) = st.mounted_drive() {
                        shell_open(&format!("{drv}\\"));
                    }
                }
            }
            HotSpot::DashRowEdit(idx) => {
                self.selected_row = Some(idx);
                if let Some((prof, _)) = self.rows.get(idx).cloned() {
                    self.enter_edit_profile(prof, false);
                }
            }
            HotSpot::DashRowDelete(idx) => {
                if let Some((prof, _)) = self.rows.get(idx).cloned() {
                    let prompt = tf("modal.delete_body", &[("name", prof.name.as_str())]);
                    if ask_yes_no(hwnd, &prompt, t("modal.delete_title")) {
                        match self.manager.delete_profile(&prof.id) {
                            Ok(()) => {
                                self.rows = self.manager.snapshot();
                                if self.rows.is_empty() {
                                    self.selected_row = None;
                                } else if let Some(sel) = self.selected_row {
                                    self.selected_row = Some(sel.min(self.rows.len() - 1));
                                }
                                self.clamp_dash_scroll();
                                self.set_banner(BannerKind::Info, t("banner.profile_deleted"), 6);
                            }
                            Err(e) => self.set_banner(BannerKind::Error, e, 10),
                        }
                    }
                }
            }
            HotSpot::ToggleWinStartup => {
                let next = !self.val_win_startup;
                match set_windows_startup_enabled(next) {
                    Ok(()) => self.val_win_startup = next,
                    Err(e) => self.set_banner(BannerKind::Error, e, 10),
                }
            }
            HotSpot::ToggleNotifications => {
                let next = self.val_notifications.cycle_next();
                match self.manager.set_notification_mode(next) {
                    Ok(()) => self.val_notifications = next,
                    Err(e) => self.set_banner(BannerKind::Error, e, 10),
                }
            }
            HotSpot::WinFspInstallBtn => {
                prompt_winfsp_install_guide(hwnd);
                self.winfsp_missing = is_winfsp_missing();
            }
            HotSpot::DashLanguageDropdown => {
                let plan = self.compute_dashboard_layout();
                let options = language_menu_options();
                let cur_pref = current_preference();
                let cur_idx = options
                    .iter()
                    .position(|(code, _)| *code == cur_pref)
                    .unwrap_or(0);
                let labels: Vec<&str> = options.iter().map(|(_, lbl)| lbl.as_str()).collect();
                if let Some(chosen_idx) =
                    self.open_dropdown_menu(hwnd, plan.rc_lang_dropdown, &labels, cur_idx, false)
                {
                    let (chosen_code, _) = options[chosen_idx];
                    if let Err(e) = self.manager.set_language_preference(chosen_code) {
                        self.set_banner(BannerKind::Error, e, 10);
                    } else {
                        self.banner = None;
                        self.refresh_fonts_if_locale_changed();
                        self.sync_edit_controls();
                    }
                }
            }

            // ─── EditProfile Actions ─────────────────────────────────────
            HotSpot::EditBack | HotSpot::EditCancel => {
                let _ = self.try_leave_edit_profile(hwnd);
            }
            HotSpot::EditTestConn => {
                self.start_connection_test(hwnd);
            }
            HotSpot::EditDuplicate => {
                let pid = self.editing_profile.id.clone();
                match self.manager.duplicate_profile(&pid) {
                    Ok(cloned) => {
                        self.rows = self.manager.snapshot();
                        self.enter_edit_profile(cloned, false);
                        self.set_banner(BannerKind::Success, t("banner.profile_duplicated"), 8);
                    }
                    Err(e) => self.set_banner(BannerKind::Error, e, 10),
                }
            }
            HotSpot::EditSaveOnly => match self.collect_and_save(hwnd) {
                Ok(_) => {
                    self.enter_dashboard();
                    self.set_banner(BannerKind::Success, t("banner.profile_saved"), 6);
                }
                Err(e) => self.set_banner(BannerKind::Error, e, 12),
            },
            HotSpot::EditSaveAndConnect => match self.collect_and_save(hwnd) {
                Ok(saved_id) => {
                    self.enter_dashboard();
                    if is_winfsp_missing() {
                        prompt_winfsp_install_guide(hwnd);
                    } else {
                        self.manager.start_mount_async(&saved_id);
                        self.sync_spinner_timer();
                    }
                }
                Err(e) => self.set_banner(BannerKind::Error, e, 12),
            },
            HotSpot::EditSaveAndReconnect => match self.collect_and_save(hwnd) {
                Ok(saved_id) => {
                    let prof_name = self.editing_profile.name.clone();
                    self.enter_dashboard();
                    if is_winfsp_missing() {
                        prompt_winfsp_install_guide(hwnd);
                    } else {
                        self.set_banner(
                            BannerKind::Info,
                            tf("banner.reconnecting", &[("name", prof_name.as_str())]),
                            8,
                        );
                        self.manager.restart_mount_async(&saved_id);
                        self.sync_spinner_timer();
                    }
                }
                Err(e) => self.set_banner(BannerKind::Error, e, 12),
            },
            HotSpot::BtnToggleSecretReveal => {
                let next = !self.secret_revealed;
                self.set_secret_revealed(next);
                if let Some((key, anchor_rc, text)) =
                    self.resolve_tooltip(self.last_mouse_pt.0, self.last_mouse_pt.1)
                {
                    if let Some(ref mut cur) = self.tooltip {
                        cur.key = key;
                        cur.anchor_rc = anchor_rc;
                        cur.text = text;
                        if cur.visible {
                            self.present_tooltip_popup();
                        }
                    }
                }
                unsafe {
                    SetFocus(self.ed_secret);
                }
            }
            HotSpot::ToggleAutoMount => {
                self.val_automount = !self.val_automount;
                if !self.val_automount {
                    let _ = self.dismiss_tooltip();
                }
            }
            HotSpot::DropAutoMountDelay => {
                let ViewMode::EditProfile { is_new } = self.view else {
                    return;
                };
                let plan = self.compute_edit_layout(is_new);
                let Some(dd) = plan
                    .dropdowns
                    .iter()
                    .find(|d| d.spot == HotSpot::DropAutoMountDelay)
                else {
                    return;
                };
                let mut labels: Vec<String> = AUTO_MOUNT_DELAY_PRESETS
                    .iter()
                    .map(|&secs| {
                        if secs == 0 {
                            String::from(t("edit.opt.delay_menu_immediate"))
                        } else {
                            let s = secs.to_string();
                            tf("edit.opt.delay_menu_secs", &[("secs", s.as_str())])
                        }
                    })
                    .collect();
                labels.push(String::from(t("edit.opt.delay_menu_custom")));
                let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
                let current_idx = AUTO_MOUNT_DELAY_PRESETS
                    .iter()
                    .position(|&s| s == self.val_automount_delay_secs)
                    .unwrap_or(AUTO_MOUNT_DELAY_PRESETS.len());
                if let Some(choice) =
                    self.open_dropdown_menu(hwnd, dd.box_rc, &refs, current_idx, false)
                {
                    if let Some(&preset) = AUTO_MOUNT_DELAY_PRESETS.get(choice) {
                        self.val_automount_delay_secs = preset;
                    } else if let Some(raw) = prompt_text_modal(
                        hwnd,
                        self.app_icon,
                        t("edit.opt.delay_modal_title"),
                        t("edit.opt.delay_modal_desc"),
                        &self.val_automount_delay_secs.to_string(),
                    ) {
                        match raw.trim().parse::<u16>() {
                            Ok(secs) if secs <= MAX_AUTO_MOUNT_DELAY_SECS => {
                                self.val_automount_delay_secs = secs;
                            }
                            _ => {
                                self.set_banner(
                                    BannerKind::Warning,
                                    t("banner.delay_invalid"),
                                    6,
                                );
                            }
                        }
                    }
                }
            }
            HotSpot::ToggleReadOnly => {
                self.val_readonly = !self.val_readonly;
            }
            HotSpot::ToggleFileLock => {
                if !self.val_readonly && self.current_backend() != ProfileBackendKind::HttpDir {
                    self.val_file_lock = !self.val_file_lock;
                }
            }
            HotSpot::BtnFileLockHelp => {
                let body = format!(
                    "{}\n\n{}",
                    t("help.file_lock.body"),
                    t("help.file_lock.open_guide")
                );
                if ask_yes_no_info(hwnd, &body, t("help.file_lock.title")) {
                    shell_open(&velomount_file_lock_guide_url(None));
                }
            }
            HotSpot::AccordionAdvanced => {
                self.advanced_open = !self.advanced_open;
                self.sync_edit_controls();
            }
            HotSpot::ToggleBackendOpt => {
                self.val_backend_opt = !self.val_backend_opt;
            }
            HotSpot::ToggleDiskCache => {
                self.val_use_disk_cache = !self.val_use_disk_cache;
            }
            HotSpot::BtnOpenDiskCache => {
                show_disk_cache_window(self.manager.clone(), hwnd, self.app_icon);
            }
            HotSpot::BtnBackendOptHelp => {
                let (title, _, detail) = backend_opt_help_copy(self.current_backend());
                if !detail.is_empty() {
                    msg_box(hwnd, detail, title, MB_OK | MB_ICONINFORMATION);
                }
            }
            HotSpot::DropBackend => {
                let ViewMode::EditProfile { is_new } = self.view else {
                    return;
                };
                let plan = self.compute_edit_layout(is_new);
                let Some(dd) = plan.dropdowns.iter().find(|d| d.spot == HotSpot::DropBackend) else {
                    return;
                };
                let backends = backend_items();
                if let Some(new_idx) =
                    self.open_dropdown_menu(hwnd, dd.box_rc, &backends, self.sel_backend_idx, true)
                {
                    if new_idx != self.sel_backend_idx {
                        self.set_secret_revealed(false);
                        let prev_kind = self.current_backend();
                        let new_kind = index_to_backend_kind(new_idx);
                        let mut snapshot = self.editing_profile.clone();
                        self.capture_current_backend_fields_into(&mut snapshot);
                        snapshot.backend_kind = new_kind;
                        self.editing_profile = snapshot;
                        self.sel_backend_idx = new_idx;
                        self.populate_backend_fields();
                        self.sync_edit_controls();

                        if prev_kind != ProfileBackendKind::GoogleDrive
                            && new_kind == ProfileBackendKind::GoogleDrive
                        {
                            self.set_banner(BannerKind::Info, t("banner.gdrive_note"), 14);
                        }
                    }
                }
            }
            HotSpot::DropDrive => {
                let ViewMode::EditProfile { is_new } = self.view else {
                    return;
                };
                let plan = self.compute_edit_layout(is_new);
                let Some(dd) = plan.dropdowns.iter().find(|d| d.spot == HotSpot::DropDrive) else {
                    return;
                };
                let drive_tpl = if self.sel_mount_mode_idx == 1 {
                    "common.local_disk_full"
                } else {
                    "common.network_drive_full"
                };
                let labels: Vec<String> = self
                    .drive_choices
                    .iter()
                    .map(|d| {
                        if d == "*" {
                            String::from(t("common.auto_assign"))
                        } else {
                            tf(drive_tpl, &[("drive", d.as_str())])
                        }
                    })
                    .collect();
                let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
                if let Some(new_idx) =
                    self.open_dropdown_menu(hwnd, dd.box_rc, &refs, self.sel_drive_idx, false)
                {
                    self.sel_drive_idx = new_idx;
                }
            }
            HotSpot::DropMountMode => {
                let ViewMode::EditProfile { is_new } = self.view else {
                    return;
                };
                let plan = self.compute_edit_layout(is_new);
                let Some(dd) = plan
                    .dropdowns
                    .iter()
                    .find(|d| d.spot == HotSpot::DropMountMode)
                else {
                    return;
                };
                let items = [
                    t("mount_mode.menu_network"),
                    t("mount_mode.menu_local_disk"),
                ];
                if let Some(new_idx) = self.open_dropdown_menu(
                    hwnd,
                    dd.box_rc,
                    &items,
                    self.sel_mount_mode_idx.min(1),
                    false,
                ) {
                    self.sel_mount_mode_idx = new_idx;
                }
            }
            HotSpot::DropAuth => {
                let ViewMode::EditProfile { is_new } = self.view else {
                    return;
                };
                let plan = self.compute_edit_layout(is_new);
                let Some(dd) = plan.dropdowns.iter().find(|d| d.spot == HotSpot::DropAuth) else {
                    return;
                };
                let items = if self.current_backend() == ProfileBackendKind::Ftp {
                    ftp_security_items()
                } else {
                    auth_items()
                };
                if let Some(new_idx) =
                    self.open_dropdown_menu(hwnd, dd.box_rc, &items, self.sel_auth_idx, false)
                {
                    self.sel_auth_idx = new_idx;
                    if self.current_backend() == ProfileBackendKind::Ftp {
                        let cur_p = get_control_text(self.ed_port).trim().to_string();
                        if new_idx == 1 && (cur_p == "21" || cur_p.is_empty()) {
                            set_control_text(self.ed_port, "990");
                        } else if new_idx != 1 && cur_p == "990" {
                            set_control_text(self.ed_port, "21");
                        }
                    } else if new_idx == 2 {
                        set_control_text(
                            self.ed_keypath,
                            if self.editing_profile.has_saved_inline_key() {
                                t("hint.inline_key_saved")
                            } else {
                                t("hint.inline_key_empty")
                            },
                        );
                    } else if get_control_text(self.ed_keypath).starts_with('[') {
                        set_control_text(self.ed_keypath, &self.editing_profile.sftp_key_path);
                    }
                    self.update_cue_banners();
                    self.sync_edit_controls();
                }
            }
            HotSpot::DropHostKey => {
                let ViewMode::EditProfile { is_new } = self.view else {
                    return;
                };
                let plan = self.compute_edit_layout(is_new);
                let Some(dd) = plan.dropdowns.iter().find(|d| d.spot == HotSpot::DropHostKey) else {
                    return;
                };
                let is_sftp = self.current_backend() == ProfileBackendKind::Sftp;
                let items = if is_sftp {
                    hostkey_items()
                } else {
                    tls_trust_items()
                };
                if let Some(new_idx) =
                    self.open_dropdown_menu(hwnd, dd.box_rc, &items, self.sel_hostkey_idx, false)
                {
                    self.sel_hostkey_idx = new_idx;
                    if is_sftp {
                        if new_idx == 2 {
                            let cur = get_control_text(self.ed_hostkey_val);
                            if cur.contains("known_hosts") {
                                set_control_text(self.ed_hostkey_val, "");
                            }
                        } else if get_control_text(self.ed_hostkey_val).is_empty() {
                            set_control_text(
                                self.ed_hostkey_val,
                                &default_known_hosts_path().to_string_lossy(),
                            );
                        }
                    }
                    self.update_cue_banners();
                    self.sync_edit_controls();
                }
            }
            HotSpot::BtnResetTlsTrust => {
                let mut draft = self.editing_profile.clone();
                draft.backend_kind = self.current_backend();
                self.capture_current_backend_fields_into(&mut draft);
                let Some((host, port)) = extract_tls_host_port(&draft) else {
                    self.set_banner(BannerKind::Warning, t("banner.tls_reset_no_host"), 10);
                    return;
                };
                if !has_saved_tls_trust(&host, port) {
                    let port_s = port.to_string();
                    self.set_banner(
                        BannerKind::Info,
                        tf(
                            "banner.tls_reset_none",
                            &[("host", host.as_str()), ("port", port_s.as_str())],
                        ),
                        10,
                    );
                    return;
                }
                let port_s = port.to_string();
                let title_w = to_wide(t("tls.reset.confirm_title"));
                let body_w = to_wide(&tf(
                    "tls.reset.confirm_body",
                    &[("host", host.as_str()), ("port", port_s.as_str())],
                ));
                let ans = unsafe {
                    MessageBoxW(
                        hwnd,
                        body_w.as_ptr(),
                        title_w.as_ptr(),
                        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
                    )
                };
                if ans == IDYES {
                    match reset_saved_tls_trust(&host, port) {
                        Ok(true) => {
                            self.manager.record_activity(
                                ActivityLevel::Warning,
                                draft.name.clone(),
                                tf(
                                    "alog.ev.tls_trust_reset",
                                    &[("host", host.as_str()), ("port", port_s.as_str())],
                                ),
                            );
                            self.set_banner(
                                BannerKind::Success,
                                tf(
                                    "banner.tls_reset_done",
                                    &[("host", host.as_str()), ("port", port_s.as_str())],
                                ),
                                12,
                            );
                        }
                        Ok(false) => {
                            self.set_banner(
                                BannerKind::Info,
                                tf(
                                    "banner.tls_reset_none",
                                    &[("host", host.as_str()), ("port", port_s.as_str())],
                                ),
                                10,
                            );
                        }
                        Err(e) => {
                            self.set_banner(BannerKind::Error, e, 12);
                        }
                    }
                }
            }
            HotSpot::BtnBrowseKey => match self.current_backend() {
                ProfileBackendKind::Sftp => {
                    if self.sel_auth_idx == 2 {
                        if let Some(pem) = prompt_secret_modal(
                            hwnd,
                            self.app_icon,
                            t("modal.inline_key_title"),
                            t("modal.inline_key_hint"),
                            true,
                        ) {
                            match self.editing_profile.set_inline_key_plaintext(&pem) {
                                Ok(()) => {
                                    set_control_text(self.ed_keypath, t("hint.inline_key_saved"));
                                    self.set_banner(BannerKind::Success, t("banner.key_applied"), 8);
                                }
                                Err(e) => self.set_banner(BannerKind::Error, e, 10),
                            }
                        }
                    } else if let Some(p) = pick_open_file(hwnd, t("modal.pick_key_file")) {
                        set_control_text(self.ed_keypath, &p.to_string_lossy());
                    }
                }
                ProfileBackendKind::GoogleDrive
                | ProfileBackendKind::OneDrive
                | ProfileBackendKind::Dropbox => {
                    if let Some(secret) = prompt_secret_modal(
                        hwnd,
                        self.app_icon,
                        t("modal.client_secret_title"),
                        t("modal.client_secret_hint"),
                        false,
                    ) {
                        match self.editing_profile.set_oauth_client_secret_plaintext(&secret) {
                            Ok(()) => set_control_text(
                                self.ed_keypath,
                                if self.editing_profile.has_saved_oauth_client_secret() {
                                    t("hint.client_secret_saved")
                                } else {
                                    t("hint.cleared")
                                },
                            ),
                            Err(e) => self.set_banner(BannerKind::Error, e, 10),
                        }
                    }
                }
                _ => {}
            },
            HotSpot::BtnBrowseKh => match self.current_backend() {
                ProfileBackendKind::Sftp => {
                    if let Some(p) = pick_open_file(hwnd, t("modal.pick_known_hosts")) {
                        if file_looks_like_private_key(&p) {
                            self.sel_auth_idx = 1;
                            set_control_text(self.ed_keypath, &p.to_string_lossy());
                            self.sync_edit_controls();
                            self.set_banner(BannerKind::Info, t("banner.key_moved_from_kh"), 10);
                        } else {
                            set_control_text(self.ed_hostkey_val, &p.to_string_lossy());
                        }
                    }
                }
                ProfileBackendKind::GoogleDrive
                | ProfileBackendKind::OneDrive
                | ProfileBackendKind::Dropbox => {
                    if let Some(tok) = prompt_secret_modal(
                        hwnd,
                        self.app_icon,
                        t("modal.refresh_token_title"),
                        t("modal.refresh_token_hint"),
                        false,
                    ) {
                        match self.editing_profile.set_oauth_refresh_token_plaintext(&tok) {
                            Ok(()) => set_control_text(
                                self.ed_hostkey_val,
                                if self.editing_profile.has_saved_oauth_refresh_token() {
                                    t("hint.oauth_ready_manual")
                                } else {
                                    t("hint.oauth_not_signed_in")
                                },
                            ),
                            Err(e) => self.set_banner(BannerKind::Error, e, 10),
                        }
                    }
                }
                _ => {}
            },
            HotSpot::BtnBrowseRoot => {
                if self.current_backend() == ProfileBackendKind::LocalFolder {
                    if let Some(dir) = pick_folder(hwnd, t("modal.pick_local_folder")) {
                        set_control_text(self.ed_path_or_root, &dir.to_string_lossy());
                    }
                } else {
                    let _ = self.dismiss_tooltip();
                    let _ = self.apply_smart_address_if_needed();
                    let draft = match self.collect_draft_profile(hwnd, false) {
                        Ok(d) => d,
                        Err(e) => {
                            self.set_banner(BannerKind::Warning, e, 10);
                            return;
                        }
                    };
                    if let Err((focus_h, msg)) = self.precheck_remote_browse_ready(&draft) {
                        if focus_h != 0 {
                            unsafe {
                                SetFocus(focus_h);
                            }
                        }
                        self.set_banner(BannerKind::Warning, msg, 10);
                        return;
                    }
                    if let Some(chosen_path) =
                        prompt_remote_folder_modal(hwnd, self.app_icon, draft)
                    {
                        set_control_text(self.ed_path_or_root, &chosen_path);
                    }
                }
            }
            HotSpot::BtnOAuthImportJson => {
                if self.current_backend() == ProfileBackendKind::GoogleDrive
                    && self.import_google_client_json(hwnd)
                {
                    self.set_banner(BannerKind::Success, t("banner.google_json_loaded"), 12);
                }
            }
            HotSpot::BtnOAuthConsole => match self.current_backend() {
                ProfileBackendKind::GoogleDrive => {
                    shell_open("https://console.cloud.google.com/apis/credentials");
                }
                ProfileBackendKind::OneDrive => {
                    shell_open(
                        "https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade",
                    );
                }
                ProfileBackendKind::Dropbox => {
                    shell_open("https://www.dropbox.com/developers/apps");
                }
                _ => {}
            },
            HotSpot::BtnOAuthLogin => {
                let kind = self.current_backend();
                self.start_or_cancel_oauth_login(hwnd, kind);
            }
            HotSpot::BtnDiscoverLan => {
                self.start_lan_discovery(hwnd);
            }
        }
    }

    fn start_lan_discovery(&mut self, hwnd: isize) {
        if self.mdns_busy {
            return;
        }
        let _ = self.dismiss_tooltip();
        self.mdns_busy = true;
        self.sync_spinner_timer();
        unsafe {
            InvalidateRect(hwnd, core::ptr::null(), 0);
        }

        let slot = self.mdns_result.clone();
        std::thread::Builder::new()
            .name(String::from("velomount-mdns-sd"))
            .spawn(move || {
                let found = discover_lan_storage_services(Duration::from_millis(850));
                *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(found);
                if unsafe { IsWindow(hwnd) } != 0 {
                    unsafe {
                        let _ = PostMessageW(hwnd, WM_APP_MDNS_DONE, 0, 0);
                    }
                }
            })
            .ok();
    }

    fn handle_lan_discovery_finished(&mut self, hwnd: isize) {
        self.mdns_busy = false;
        self.sync_spinner_timer();
        let Some(found) = self
            .mdns_result
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        else {
            unsafe {
                InvalidateRect(hwnd, core::ptr::null(), 0);
            }
            return;
        };

        let ViewMode::EditProfile { is_new } = self.view else {
            return;
        };
        if found.is_empty() {
            self.set_banner(BannerKind::Info, t("banner.mdns_none"), 10);
            return;
        }

        let d = self.effective_dpi();
        let plan = self.compute_edit_layout(is_new);
        let anchor_rc = plan
            .buttons
            .iter()
            .find(|b| b.spot == HotSpot::BtnDiscoverLan)
            .map(|b| b.rc)
            .unwrap_or_else(|| rect_dpi(636, 57, 104, 28, d));

        let mut entries = Vec::with_capacity(found.len() + 2);
        entries.push(PopupMenuEntry::Header {
            label: String::from(t("mdns.popup_header")),
        });
        entries.push(PopupMenuEntry::Separator);

        for (idx, svc) in found.iter().enumerate() {
            let target_kind = mdns_protocol_to_backend(svc.protocol);
            let addr = format_mdns_addr_display(svc);
            let label = format!(
                "{}   —   {} ({})",
                svc.instance_name,
                addr,
                svc.protocol.short_label()
            );
            entries.push(
                PopupMenuEntry::item(200 + idx, label)
                    .with_protocol_icon(icon_index_for_backend_kind(target_kind)),
            );
        }

        let mut pt = POINT {
            x: anchor_rc.left,
            y: anchor_rc.bottom + scale_dpi(3, d),
        };
        unsafe {
            ClientToScreen(hwnd, &mut pt);
        }
        if let Some(chosen) = self.run_popup_menu(hwnd, pt, &entries, scale_dpi(340, d)) {
            if chosen >= 200 && (chosen - 200) < found.len() {
                self.apply_discovered_lan_service(&found[chosen - 200]);
            }
        }
    }

    fn apply_discovered_lan_service(&mut self, svc: &DiscoveredLanService) {
        let target_kind = mdns_protocol_to_backend(svc.protocol);
        let ip_host = match svc.ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => format!("[{v6}]"),
        };
        let saved_name = get_control_text(self.ed_name).trim().to_string();

        if target_kind != self.current_backend() {
            self.set_secret_revealed(false);
            let mut snap = self.editing_profile.clone();
            self.capture_current_backend_fields_into(&mut snap);
            snap.backend_kind = target_kind;
            self.editing_profile = snap;
            self.sel_backend_idx = backend_kind_to_index(target_kind);
            self.populate_backend_fields();
        }

        match svc.protocol {
            MdnsStorageProtocol::Sftp => {
                set_control_text(self.ed_host, &ip_host);
                set_control_text(self.ed_port, &svc.port.to_string());
                if let Some(ref p) = svc.path {
                    set_control_text(self.ed_path_or_root, p);
                }
            }
            MdnsStorageProtocol::Smb => {
                set_control_text(self.ed_host, &ip_host);
                set_control_text(self.ed_port, &svc.port.to_string());
                if let Some(ref p) = svc.path {
                    let clean = p.trim_matches('/');
                    if let Some((share, rest)) = clean.split_once('/') {
                        set_control_text(self.ed_keypath, share);
                        set_control_text(self.ed_path_or_root, &format!("/{rest}"));
                    } else if !clean.is_empty() {
                        set_control_text(self.ed_keypath, clean);
                    }
                }
            }
            MdnsStorageProtocol::WebDav | MdnsStorageProtocol::WebDavs => {
                let is_tls = svc.protocol == MdnsStorageProtocol::WebDavs;
                let scheme = if is_tls { "https" } else { "http" };
                let def_port = if is_tls { 443 } else { 80 };
                let port_part = if svc.port == def_port || svc.port == 0 {
                    String::new()
                } else {
                    format!(":{}", svc.port)
                };
                let path_part = svc.path.as_deref().unwrap_or("");
                set_control_text(self.ed_host, &format!("{scheme}://{ip_host}{port_part}{path_part}"));
                set_control_text(self.ed_path_or_root, "/");
            }
            MdnsStorageProtocol::Ftp | MdnsStorageProtocol::Ftps => {
                let ftp_sec = if svc.protocol == MdnsStorageProtocol::Ftps {
                    if svc.port == 990 {
                        FtpSecurityKind::ImplicitTls
                    } else {
                        FtpSecurityKind::ExplicitTls
                    }
                } else {
                    FtpSecurityKind::Plain
                };
                self.sel_auth_idx = match ftp_sec {
                    FtpSecurityKind::ExplicitTls => 0,
                    FtpSecurityKind::ImplicitTls => 1,
                    FtpSecurityKind::Plain => 2,
                };
                set_control_text(self.ed_host, &ip_host);
                set_control_text(self.ed_port, &svc.port.to_string());
                if let Some(ref p) = svc.path {
                    set_control_text(self.ed_path_or_root, p);
                }
            }
            MdnsStorageProtocol::Nfs => {
                set_control_text(self.ed_host, &ip_host);
                set_control_text(self.ed_port, &svc.port.to_string());
                if let Some(ref p) = svc.path {
                    set_control_text(self.ed_path_or_root, p);
                }
            }
        }

        let filled_name = if saved_name.is_empty() {
            let auto_lbl = format!("{} ({})", svc.instance_name, svc.protocol.short_label());
            set_control_text(self.ed_name, &auto_lbl);
            auto_lbl
        } else {
            set_control_text(self.ed_name, &saved_name);
            saved_name
        };

        self.update_cue_banners();
        self.sync_edit_controls();
        let addr = format_mdns_addr_display(svc);
        self.set_banner(
            BannerKind::Success,
            tf(
                "banner.mdns_selected",
                &[
                    ("name", filled_name.as_str()),
                    ("proto", svc.protocol.short_label()),
                    ("addr", addr.as_str()),
                ],
            ),
            10,
        );
    }

    // ─── Draft Capture, Connection Test & OAuth Flows ────────────────────

    fn collect_draft_profile(
        &mut self,
        hwnd: isize,
        clear_secret_box: bool,
    ) -> Result<DriveProfile, String> {
        let _ = self.apply_smart_address_if_needed();
        let mut p = self.editing_profile.clone();
        let typed_name = get_control_text(self.ed_name).trim().to_string();
        p.backend_kind = self.current_backend();
        p.drive_letter = self
            .drive_choices
            .get(self.sel_drive_idx)
            .cloned()
            .unwrap_or_else(|| String::from("*"));
        p.mount_mode = if self.sel_mount_mode_idx == 1 {
            DriveMountMode::LocalDisk
        } else {
            DriveMountMode::Network
        };
        p.volume_label = get_control_text(self.ed_label).trim().to_string();
        p.auto_mount = self.val_automount;
        p.auto_mount_delay_secs = clamp_auto_mount_delay_secs(self.val_automount_delay_secs);
        p.read_only = self.val_readonly;
        p.file_lock_enabled =
            self.val_file_lock && !self.val_readonly && p.backend_kind != ProfileBackendKind::HttpDir;

        self.capture_current_backend_fields_into(&mut p);
        p.name = if typed_name.is_empty() {
            suggest_profile_display_name(&p)
        } else {
            typed_name
        };

        let typed_secret = get_control_text(self.ed_secret);
        if !typed_secret.is_empty() {
            if p.backend_kind == ProfileBackendKind::Sftp
                && typed_secret.trim_start().starts_with("-----BEGIN ")
            {
                p.set_inline_key_plaintext(&typed_secret)?;
                p.sftp_auth_kind = SftpAuthKind::InlinePrivateKey;
            } else {
                p.set_secret_plaintext(&typed_secret)?;
            }
            if clear_secret_box {
                set_control_text(self.ed_secret, "");
            }
        }

        if p.backend_kind == ProfileBackendKind::Sftp {
            if p.host_key_mode != HostKeyMode::PinSha256
                && !p.host_key_value.is_empty()
                && file_looks_like_private_key(std::path::Path::new(&p.host_key_value))
            {
                if p.sftp_key_path.is_empty() {
                    p.sftp_key_path = p.host_key_value.clone();
                    p.sftp_auth_kind = SftpAuthKind::PrivateKeyFile;
                }
                p.host_key_value = default_known_hosts_path().to_string_lossy().into_owned();
            }
            if p.host_key_value.is_empty() && p.host_key_mode != HostKeyMode::PinSha256 {
                p.host_key_value = default_known_hosts_path().to_string_lossy().into_owned();
            }
            if p.sftp_auth_kind == SftpAuthKind::InlinePrivateKey && !p.has_saved_inline_key() {
                if let Some(pem) = prompt_secret_modal(
                    hwnd,
                    self.app_icon,
                    t("modal.inline_key_title"),
                    t("modal.inline_key_hint"),
                    true,
                ) {
                    p.set_inline_key_plaintext(&pem)?;
                    self.editing_profile.set_inline_key_plaintext(&pem)?;
                } else {
                    return Err(String::from(t("err.key_input_cancelled")));
                }
            } else if p.sftp_auth_kind == SftpAuthKind::PrivateKeyFile && p.sftp_key_path.is_empty()
            {
                if p.has_saved_inline_key() {
                    p.sftp_auth_kind = SftpAuthKind::InlinePrivateKey;
                } else if p.has_saved_secret() {
                    p.sftp_auth_kind = SftpAuthKind::Password;
                }
            }
        }

        p.chunk_size_mib = get_control_text(self.ed_chunk_mib)
            .trim()
            .parse::<usize>()
            .unwrap_or(4)
            .clamp(1, 16);
        p.max_cache_mib = get_control_text(self.ed_cache_mib)
            .trim()
            .parse::<usize>()
            .unwrap_or(256)
            .clamp(16, 4096);
        p.max_concurrent_reads = get_control_text(self.ed_concurrency)
            .trim()
            .parse::<usize>()
            .unwrap_or(8)
            .clamp(1, 32);
        p.use_disk_cache = self.val_use_disk_cache;

        Ok(p)
    }

    fn collect_and_save(&mut self, hwnd: isize) -> Result<String, String> {
        self.set_secret_revealed(false);
        let p = self.collect_draft_profile(hwnd, true)?;
        if get_control_text(self.ed_name).trim().is_empty() {
            set_control_text(self.ed_name, &p.name);
        }
        let saved_id = p.id.clone();
        self.manager.upsert_profile(p.clone())?;
        self.editing_profile = p;
        self.rows = self.manager.snapshot();
        self.initial_edit_fingerprint = self.compute_form_fingerprint();
        Ok(saved_id)
    }

    fn start_connection_test(&mut self, hwnd: isize) {
        if self.test_conn_busy {
            return;
        }
        let draft = match self.collect_draft_profile(hwnd, false) {
            Ok(p) => p,
            Err(e) => {
                self.set_banner(BannerKind::Warning, e, 10);
                return;
            }
        };

        self.launch_connection_test_worker(hwnd, draft);
    }

    fn launch_connection_test_worker(&mut self, hwnd: isize, draft: DriveProfile) {
        self.test_conn_busy = true;
        self.sync_spinner_timer();
        self.set_banner(BannerKind::Info, t("banner.testing_connection"), 30);

        let res_slot = self.test_conn_result.clone();
        std::thread::Builder::new()
            .name(String::from("velomount-conn-test"))
            .spawn(move || {
                let outcome = test_profile_connection_detailed(&draft);
                *res_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some((draft, outcome));
                if unsafe { IsWindow(hwnd) } != 0 {
                    unsafe {
                        let _ = PostMessageW(hwnd, WM_APP_TEST_CONN_DONE, 0, 0);
                    }
                }
            })
            .ok();
    }

    fn handle_connection_test_finished(&mut self, hwnd: isize) {
        self.test_conn_busy = false;
        self.sync_spinner_timer();
        let Some((draft, outcome)) = self
            .test_conn_result
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        else {
            self.sync_edit_controls();
            return;
        };

        match outcome {
            Ok(report) => {
                let clean = report.status_bar_summary.trim();
                self.set_banner(
                    BannerKind::Success,
                    tf("banner.test_success", &[("detail", clean)]),
                    15,
                );
            }
            Err(fail) => {
                if let Some(ref rej) = fail.tls_rejection {
                    if rej.kind == velomount_core::TlsRejectKind::WebPkiDowngrade {
                        self.set_banner(
                            BannerKind::Error,
                            tf("banner.test_failed", &[("error", fail.message.as_str())]),
                            20,
                        );
                        show_tls_downgrade_blocked_alert(hwnd, rej);
                        return;
                    }
                    if rej.kind == velomount_core::TlsRejectKind::WebPkiCertExpired {
                        self.set_banner(
                            BannerKind::Warning,
                            tf("banner.test_failed", &[("error", fail.message.as_str())]),
                            20,
                        );
                        show_tls_expired_alert(hwnd, rej);
                        return;
                    }
                    if is_promptable_tls_rejection(rej) {
                        match prompt_tls_certificate_trust(hwnd, rej) {
                            Ok(true) => {
                                let port_s = rej.port.to_string();
                                self.manager.record_activity(
                                    ActivityLevel::Info,
                                    draft.name.clone(),
                                    tf(
                                        "alog.ev.tls_pinned",
                                        &[
                                            ("host", rej.host.as_str()),
                                            ("port", port_s.as_str()),
                                            ("sha256", rej.actual_sha256.as_str()),
                                        ],
                                    ),
                                );
                                self.launch_connection_test_worker(hwnd, draft);
                                return;
                            }
                            Ok(false) => {
                                self.set_banner(BannerKind::Warning, t("tls.err.user_declined"), 12);
                                return;
                            }
                            Err(save_err) => {
                                self.set_banner(
                                    BannerKind::Error,
                                    tf("banner.test_failed", &[("error", save_err.as_str())]),
                                    15,
                                );
                                return;
                            }
                        }
                    }
                }
                self.set_banner(
                    BannerKind::Error,
                    tf("banner.test_failed", &[("error", fail.message.as_str())]),
                    15,
                );
            }
        }
    }

    fn import_google_client_json(&mut self, hwnd: isize) -> bool {
        let Some(path) = pick_open_file(hwnd, t("modal.pick_google_json")) else {
            return false;
        };
        let raw = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                let err = e.to_string();
                self.set_banner(
                    BannerKind::Error,
                    tf("banner.json_read_failed", &[("error", err.as_str())]),
                    10,
                );
                return false;
            }
        };
        match parse_google_client_secret_json(&raw) {
            Ok(imported) => {
                if let Err(e) = self
                    .editing_profile
                    .set_oauth_client_secret_plaintext(imported.client_secret.expose())
                {
                    self.set_banner(BannerKind::Error, e, 10);
                    return false;
                }
                self.editing_profile.cloud_client_id = imported.client_id.clone();
                set_control_text(self.ed_host, &imported.client_id);
                set_control_text(self.ed_keypath, t("hint.client_secret_saved"));
                true
            }
            Err(e) => {
                self.set_banner(BannerKind::Warning, e, 12);
                false
            }
        }
    }

    fn start_or_cancel_oauth_login(&mut self, hwnd: isize, kind: ProfileBackendKind) {
        if let Some(cancel_flag) = self.oauth_cancel.take() {
            cancel_flag.store(true, Ordering::Release);
            self.sync_spinner_timer();
            self.set_banner(BannerKind::Info, t("banner.oauth_cancelled"), 6);
            return;
        }

        let provider = match kind {
            ProfileBackendKind::GoogleDrive => OAuthProvider::GoogleDrive,
            ProfileBackendKind::OneDrive => OAuthProvider::OneDrive,
            ProfileBackendKind::Dropbox => OAuthProvider::Dropbox,
            _ => return,
        };

        let mut snap = self.editing_profile.clone();
        self.capture_current_backend_fields_into(&mut snap);
        self.editing_profile = snap;

        if provider == OAuthProvider::GoogleDrive
            && (self.editing_profile.cloud_client_id.trim().is_empty()
                || !self.editing_profile.has_saved_oauth_client_secret())
        {
            if ask_yes_no_info(
                hwnd,
                t("modal.gdrive_need_json_body"),
                t("modal.gdrive_need_json_title"),
            ) {
                if !self.import_google_client_json(hwnd) {
                    return;
                }
            } else {
                return;
            }
        }

        let client_id = self.editing_profile.cloud_client_id.trim().to_string();
        if client_id.is_empty() {
            unsafe {
                SetFocus(self.ed_host);
            }
            self.set_banner(BannerKind::Warning, t("banner.oauth_need_client_id"), 10);
            return;
        }
        let client_secret = match self.editing_profile.decrypt_oauth_client_secret() {
            Ok(sec) => sec,
            Err(e) => {
                self.set_banner(BannerKind::Error, e, 10);
                return;
            }
        };

        let cancel = Arc::new(AtomicBool::new(false));
        self.oauth_cancel = Some(cancel.clone());
        self.sync_spinner_timer();
        self.set_banner(
            BannerKind::Info,
            tf(
                "banner.oauth_browser_opened",
                &[("provider", provider.display_name())],
            ),
            120,
        );

        let req = OAuthPkceRequest::new(provider, client_id, client_secret);
        let profile_id = self.editing_profile.id.clone();
        let res_slot = self.oauth_result.clone();

        std::thread::Builder::new()
            .name(String::from("velomount-oauth-pkce"))
            .spawn(move || {
                let outcome = run_pkce_browser_login(req, cancel, |auth_url| {
                    shell_open(auth_url);
                });
                *res_slot.lock().unwrap_or_else(|e| e.into_inner()) =
                    Some((profile_id, provider, outcome));
                if unsafe { IsWindow(hwnd) } != 0 {
                    unsafe {
                        let _ = PostMessageW(hwnd, WM_APP_OAUTH_DONE, 0, 0);
                    }
                }
            })
            .ok();
    }

    fn handle_oauth_finished(&mut self, hwnd: isize) {
        self.oauth_cancel = None;
        self.sync_spinner_timer();
        let payload = self
            .oauth_result
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();

        let Some((pid, provider, outcome)) = payload else {
            self.sync_edit_controls();
            return;
        };

        unsafe {
            SetForegroundWindow(hwnd);
        }

        match outcome {
            Ok(tokens) => {
                if !matches!(self.view, ViewMode::EditProfile { .. }) || self.editing_profile.id != pid
                {
                    if let Some((orig, _)) = self.rows.iter().find(|(p, _)| p.id == pid).cloned() {
                        self.enter_edit_profile(orig, false);
                    }
                }
                let apply_res = if let Some(rt) = tokens.refresh_token {
                    if matches!(provider, OAuthProvider::OneDrive | OAuthProvider::Dropbox) {
                        // Native OneDriveBackend & DropboxBackend use the fresh access_token immediately
                        // and transparently refresh via refresh_token on expiry / 401.
                        self.editing_profile
                            .set_secret_plaintext(tokens.access_token.expose())
                            .and_then(|()| {
                                self.editing_profile
                                    .set_oauth_refresh_token_plaintext(rt.expose())
                            })
                    } else {
                        self.editing_profile.encrypted_secret_hex.clear();
                        self.editing_profile
                            .set_oauth_refresh_token_plaintext(rt.expose())
                    }
                } else {
                    self.editing_profile
                        .set_secret_plaintext(tokens.access_token.expose())
                };
                if let Err(e) = apply_res {
                    self.set_banner(BannerKind::Error, e, 12);
                    return;
                }
                set_control_text(self.ed_hostkey_val, t("hint.oauth_ready"));
                self.set_banner(
                    BannerKind::Success,
                    tf(
                        "banner.oauth_success",
                        &[("provider", provider.display_name())],
                    ),
                    14,
                );
            }
            Err(err_msg) => {
                if !err_msg.contains("취소") && !err_msg.to_ascii_lowercase().contains("cancel") {
                    self.set_banner(
                        BannerKind::Error,
                        tf(
                            "banner.oauth_failed",
                            &[
                                ("provider", provider.display_name()),
                                ("error", err_msg.as_str()),
                            ],
                        ),
                        15,
                    );
                }
            }
        }
    }
}

unsafe extern "system" fn settings_wnd_proc(
    hwnd: isize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    catch_wndproc("settings_wnd_proc", || {
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut SettingsState;

        match msg {
            WM_NCCALCSIZE => {
                if w_param != 0 && l_param != 0 {
                    let params = unsafe { &mut *(l_param as *mut NCCALCSIZE_PARAMS) };
                    let orig_top = params.rgrc[0].top;
                    let orig_left = params.rgrc[0].left;
                    let ret = unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) };
                    // Preserve native DWM left/right/bottom frame borders while removing the
                    // standard top non-client caption bar so our unified 42px title bar sits flush.
                    let top_inset = if unsafe { IsZoomed(hwnd) } != 0 {
                        (params.rgrc[0].left - orig_left).max(0)
                    } else {
                        0
                    };
                    params.rgrc[0].top = orig_top + top_inset;
                    return ret;
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_NCACTIVATE => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    st.window_active = (w_param & 0xFFFF) != 0 || st.popup_menu_open;
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                }
                // `l_param = -1` instructs DefWindowProcW to update DWM border activation
                // without repainting a classic Win32 non-client caption bar.
                unsafe { DefWindowProcW(hwnd, msg, w_param, -1) }
            }
            WM_ACTIVATE => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let active = (w_param & 0xFFFF) != 0 || st.popup_menu_open;
                    if !active {
                        let _ = st.dismiss_tooltip();
                    }
                    let mut needs_repaint = false;
                    if active {
                        let missing = is_winfsp_missing();
                        if missing != st.winfsp_missing {
                            st.winfsp_missing = missing;
                            needs_repaint = true;
                        }
                    }
                    if st.window_active != active {
                        st.window_active = active;
                        needs_repaint = true;
                    }
                    if needs_repaint {
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            0x0003 /* WM_MOVE */ | 0x00A1 /* WM_NCLBUTTONDOWN */ => {
                if !ptr.is_null() {
                    let _ = unsafe { &mut *ptr }.dismiss_tooltip();
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_GETMINMAXINFO => {
                if l_param != 0 {
                    let dpi = unsafe {
                        let d = if hwnd != 0 { GetDpiForWindow(hwnd) } else { 0 };
                        if d == 0 { GetDpiForSystem().max(96) } else { d }
                    };
                    let (fixed_w, min_h) = outer_size_for_client(dpi, CLIENT_W, CLIENT_H);
                    let mmi = unsafe { &mut *(l_param as *mut MINMAXINFO) };
                    mmi.pt_min_track_size.x = fixed_w;
                    mmi.pt_max_track_size.x = fixed_w;
                    mmi.pt_min_track_size.y = min_h;
                    return 0;
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_SIZE => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let _ = st.dismiss_tooltip();
                    if w_param == SIZE_RESTORED {
                        st.record_resized_height(hwnd);
                    }
                    st.clamp_dash_scroll();
                    st.sync_edit_controls();
                }
                0
            }
            WM_EXITSIZEMOVE => {
                if !ptr.is_null() {
                    unsafe { &mut *ptr }.persist_window_height_if_dirty();
                }
                0
            }
            WM_NCHITTEST => {
                let def_ht = unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) };
                match def_ht {
                    HTLEFT | HTRIGHT => return HTBORDER,
                    HTTOPLEFT | HTTOPRIGHT => return HTTOP,
                    HTBOTTOMLEFT | HTBOTTOMRIGHT => return HTBOTTOM,
                    _ => {}
                }
                if def_ht != HTCLIENT || ptr.is_null() {
                    return def_ht;
                }
                let st = unsafe { &*ptr };
                let mut pt = POINT {
                    x: (l_param & 0xFFFF) as i16 as i32,
                    y: ((l_param >> 16) & 0xFFFF) as i16 as i32,
                };
                unsafe {
                    ScreenToClient(hwnd, &mut pt);
                }
                let d = st.effective_dpi();
                if pt.y >= 0
                    && pt.y < scale_dpi(5, d)
                    && pt.x >= scale_dpi(40, d)
                    && pt.x < scale_dpi(688, d)
                {
                    return HTTOP;
                }
                st.hit_test_nc_zone(pt.x, pt.y)
            }
            WM_NCMOUSEMOVE => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let _ = st.dismiss_tooltip();
                    if st.hovered.take().is_some() {
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                if !ptr.is_null() {
                    unsafe { &*ptr }.paint(hwnd);
                    return 0;
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_CTLCOLOREDIT => {
                if !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    let hdc = w_param as isize;
                    unsafe {
                        SetBkColor(hdc, st.palette.bg_input.to_colorref());
                        SetTextColor(hdc, st.palette.text_primary.to_colorref());
                    }
                    return st.brushes.input_bg;
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_CTLCOLORSTATIC => {
                if !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    let hdc = w_param as isize;
                    unsafe {
                        SetBkColor(hdc, st.palette.bg_input_disabled.to_colorref());
                        SetTextColor(hdc, st.palette.text_secondary.to_colorref());
                    }
                    return st.brushes.input_disabled_bg;
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_SETTINGCHANGE => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let _ = st.dismiss_tooltip();
                    st.palette = FluentPalette::from_system();
                    st.brushes = FluentBrushes::new(&st.palette);
                    enable_win11_custom_titlebar(hwnd, &st.palette);
                    unsafe {
                        for eh in [
                            st.ed_name,
                            st.ed_label,
                            st.ed_host,
                            st.ed_port,
                            st.ed_user,
                            st.ed_keypath,
                            st.ed_secret,
                            st.ed_hostkey_val,
                            st.ed_path_or_root,
                            st.ed_chunk_mib,
                            st.ed_cache_mib,
                            st.ed_concurrency,
                        ] {
                            if eh != 0 {
                                InvalidateRect(eh, core::ptr::null(), 1);
                            }
                        }
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                }
                0
            }
            WM_TIMER => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    if w_param == TIMER_STATUS_REFRESH {
                        let mut needs_repaint = false;
                        if st
                            .banner
                            .as_ref()
                            .is_some_and(|b| Instant::now() >= b.expires_at)
                        {
                            st.banner = None;
                            st.clamp_dash_scroll();
                            st.sync_edit_controls();
                        }
                        if st.view == ViewMode::Dashboard {
                            let cur_uploads = st.manager.total_pending_uploads();
                            if cur_uploads != st.last_pending_uploads {
                                st.last_pending_uploads = cur_uploads;
                                needs_repaint = true;
                            }
                            if st.sample_dashboard_transfer_rates() {
                                needs_repaint = true;
                            }
                        }
                        if needs_repaint {
                            unsafe {
                                InvalidateRect(hwnd, core::ptr::null(), 0);
                            }
                        }
                    } else if w_param == TIMER_BUSY_SPINNER {
                        if st.has_active_spinner() {
                            st.spinner_deg = (st.spinner_deg + 30.0) % 360.0;
                            unsafe {
                                InvalidateRect(hwnd, core::ptr::null(), 0);
                            }
                        } else {
                            st.sync_spinner_timer();
                        }
                    } else if w_param == TIMER_TOOLTIP_DELAY {
                        unsafe {
                            KillTimer(hwnd, TIMER_TOOLTIP_DELAY);
                        }
                        let mut should_show = false;
                        if let Some(ref mut tip) = st.tooltip {
                            if !tip.visible {
                                tip.visible = true;
                                should_show = true;
                            }
                        }
                        if should_show {
                            st.present_tooltip_popup();
                        }
                    }
                }
                0
            }
            WM_APP_OAUTH_DONE => {
                if !ptr.is_null() {
                    unsafe { &mut *ptr }.handle_oauth_finished(hwnd);
                }
                0
            }
            WM_APP_TEST_CONN_DONE => {
                if !ptr.is_null() {
                    unsafe { &mut *ptr }.handle_connection_test_finished(hwnd);
                }
                0
            }
            WM_APP_MDNS_DONE => {
                if !ptr.is_null() {
                    unsafe { &mut *ptr }.handle_lan_discovery_finished(hwnd);
                }
                0
            }
            WM_SETCURSOR => {
                if !ptr.is_null() && (l_param & 0xFFFF) == 1 {
                    let st = unsafe { &*ptr };
                    if let Some(spot) = st.hovered {
                        let cursor = match spot {
                            HotSpot::CaptionMinimize
                            | HotSpot::CaptionClose
                            | HotSpot::InputBox(_)
                            | HotSpot::DashRowBody(_)
                            | HotSpot::DashScrollThumb
                            | HotSpot::DashScrollTrack => IDC_ARROW,
                            _ => IDC_HAND,
                        };
                        unsafe {
                            SetCursor(LoadCursorW(0, cursor));
                        }
                        return 1;
                    }
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_MOUSEMOVE => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    if !st.tracking_mouse {
                        let mut tme = TRACKMOUSEEVENT {
                            cb_size: size_of::<TRACKMOUSEEVENT>() as u32,
                            dw_flags: TME_LEAVE,
                            hwnd_track: hwnd,
                            dw_hover_time: 0,
                        };
                        unsafe {
                            TrackMouseEvent(&mut tme);
                        }
                        st.tracking_mouse = true;
                    }
                    let x = (l_param & 0xFFFF) as i16 as i32;
                    let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;

                    match st.dash_drag {
                        Some(DashDragMode::Scrollbar { grab_offset_y }) => {
                            let plan = st.compute_dashboard_layout();
                            if let Some(thumb_rc) = plan.rc_scroll_thumb {
                                let track_h = plan.rc_scroll_track.bottom - plan.rc_scroll_track.top;
                                let thumb_h = thumb_rc.bottom - thumb_rc.top;
                                let avail = (track_h - thumb_h).max(1);
                                let rel_y = (y - grab_offset_y - plan.rc_scroll_track.top)
                                    .clamp(0, avail);
                                let next = ((rel_y as i64 * plan.max_scroll_logical as i64)
                                    / (avail as i64))
                                    as i32;
                                if next != st.dash_scroll {
                                    st.dash_scroll = next.clamp(0, plan.max_scroll_logical);
                                    unsafe {
                                        InvalidateRect(hwnd, core::ptr::null(), 0);
                                    }
                                }
                            }
                            return 0;
                        }
                        Some(DashDragMode::PendingCard { row_idx, start_y }) => {
                            let thresh = scale_dpi(8, st.effective_dpi());
                            if (y - start_y).abs() >= thresh {
                                st.pressed = None;
                                let _ = st.dismiss_tooltip();
                                let slot = st.compute_drop_slot(y);
                                st.dash_drag = Some(DashDragMode::ReorderingCard {
                                    from_idx: row_idx,
                                    target_slot: slot,
                                });
                                unsafe {
                                    SetCapture(hwnd);
                                    InvalidateRect(hwnd, core::ptr::null(), 0);
                                }
                                return 0;
                            }
                        }
                        Some(DashDragMode::ReorderingCard {
                            from_idx,
                            target_slot,
                        }) => {
                            let d = st.effective_dpi();
                            let plan = st.compute_dashboard_layout();
                            let edge_zone = scale_dpi(22, d);
                            if plan.max_scroll_logical > 0 {
                                if y < plan.rc_list_clip.top + edge_zone {
                                    st.dash_scroll =
                                        (st.dash_scroll - 18).clamp(0, plan.max_scroll_logical);
                                } else if y > plan.rc_list_clip.bottom - edge_zone {
                                    st.dash_scroll =
                                        (st.dash_scroll + 18).clamp(0, plan.max_scroll_logical);
                                }
                            }
                            let next_slot = st.compute_drop_slot(y);
                            if next_slot != target_slot {
                                st.dash_drag = Some(DashDragMode::ReorderingCard {
                                    from_idx,
                                    target_slot: next_slot,
                                });
                            }
                            unsafe {
                                InvalidateRect(hwnd, core::ptr::null(), 0);
                            }
                            return 0;
                        }
                        None => {}
                    }

                    let next = st.hit_test(x, y);
                    st.update_hover_tooltip(hwnd, x, y);
                    if next != st.hovered {
                        st.hovered = next;
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                }
                0
            }
            WM_MOUSELEAVE => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    st.tracking_mouse = false;
                    let _ = st.dismiss_tooltip();
                    if st.hovered.take().is_some() {
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                }
                0
            }
            WM_MOUSEWHEEL => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    if st.view == ViewMode::Dashboard {
                        let _ = st.dismiss_tooltip();
                        let delta = ((w_param >> 16) & 0xFFFF) as i16 as i32;
                        let max_scroll = st.compute_dashboard_layout().max_scroll_logical;
                        let next = (st.dash_scroll - (delta / 120) * 44).clamp(0, max_scroll);
                        if next != st.dash_scroll {
                            st.dash_scroll = next;
                            unsafe {
                                InvalidateRect(hwnd, core::ptr::null(), 0);
                            }
                        }
                    }
                }
                0
            }
            WM_CAPTURECHANGED => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    if st.dash_drag.take().is_some() {
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                }
                0
            }
            WM_LBUTTONDOWN => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let _ = st.dismiss_tooltip();
                    let x = (l_param & 0xFFFF) as i16 as i32;
                    let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                    let hit = st.hit_test(x, y);
                    st.pressed = hit;
                    match hit {
                        Some(HotSpot::InputBox(ed_h)) => unsafe {
                            SetFocus(ed_h);
                        },
                        Some(HotSpot::DashScrollThumb) => {
                            let plan = st.compute_dashboard_layout();
                            if let Some(thumb_rc) = plan.rc_scroll_thumb {
                                st.dash_drag = Some(DashDragMode::Scrollbar {
                                    grab_offset_y: y - thumb_rc.top,
                                });
                                unsafe {
                                    SetCapture(hwnd);
                                }
                            }
                        }
                        Some(HotSpot::DashScrollTrack) => {
                            let plan = st.compute_dashboard_layout();
                            if let Some(thumb_rc) = plan.rc_scroll_thumb {
                                let page = 240;
                                let next = if y < thumb_rc.top {
                                    st.dash_scroll - page
                                } else {
                                    st.dash_scroll + page
                                };
                                st.dash_scroll = next.clamp(0, plan.max_scroll_logical);
                            }
                        }
                        Some(HotSpot::DashRowBody(idx)) => {
                            st.selected_row = Some(idx);
                            if st.rows.len() >= 2 {
                                st.dash_drag = Some(DashDragMode::PendingCard {
                                    row_idx: idx,
                                    start_y: y,
                                });
                            }
                        }
                        _ => {}
                    }
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                }
                0
            }
            WM_LBUTTONDBLCLK => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    st.dash_drag = None;
                    let _ = st.dismiss_tooltip();
                    let x = (l_param & 0xFFFF) as i16 as i32;
                    let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                    if let Some(HotSpot::DashRowBody(idx)) = st.hit_test(x, y) {
                        st.selected_row = Some(idx);
                        if let Some((prof, mount_st)) = st.rows.get(idx).cloned() {
                            if let Some(drv) = mount_st.mounted_drive() {
                                shell_open(&format!("{drv}\\"));
                            } else if matches!(
                                mount_st,
                                MountState::Stopped
                                    | MountState::Error(_)
                                    | MountState::Waiting { .. }
                            ) {
                                st.enter_edit_profile(prof, false);
                            }
                        }
                    }
                }
                0
            }
            WM_LBUTTONUP => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let x = (l_param & 0xFFFF) as i16 as i32;
                    let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                    match st.dash_drag.take() {
                        Some(DashDragMode::Scrollbar { .. }) => {
                            st.pressed = None;
                            unsafe {
                                ReleaseCapture();
                                InvalidateRect(hwnd, core::ptr::null(), 0);
                            }
                            return 0;
                        }
                        Some(DashDragMode::ReorderingCard {
                            from_idx,
                            target_slot,
                        }) => {
                            st.pressed = None;
                            unsafe {
                                ReleaseCapture();
                            }
                            if target_slot != from_idx
                                && target_slot != from_idx + 1
                                && !st.rows.is_empty()
                            {
                                let dest_idx = if target_slot > from_idx {
                                    target_slot - 1
                                } else {
                                    target_slot
                                }
                                .min(st.rows.len() - 1);
                                match st.manager.reorder_profile(from_idx, dest_idx) {
                                    Ok(true) => {
                                        st.rows = st.manager.snapshot();
                                        st.selected_row = Some(dest_idx);
                                    }
                                    Ok(false) => {}
                                    Err(e) => st.set_banner(BannerKind::Error, e, 10),
                                }
                            }
                            unsafe {
                                InvalidateRect(hwnd, core::ptr::null(), 0);
                            }
                            return 0;
                        }
                        Some(DashDragMode::PendingCard { .. }) | None => {}
                    }
                    let hit = st.hit_test(x, y);
                    let was = st.pressed.take();
                    let same_target = match (hit, was) {
                        (
                            Some(HotSpot::DashRowVolumeBar(a, _)),
                            Some(HotSpot::DashRowVolumeBar(b, _)),
                        ) => a == b,
                        _ => hit == was,
                    };
                    if let Some(spot) = hit.filter(|_| same_target) {
                        if spot == HotSpot::ToggleNotifications {
                            let plan = st.compute_dashboard_layout();
                            let next = if pt_in_rect(plan.rc_toggle_notifs, x, y) {
                                let w = (plan.rc_toggle_notifs.right - plan.rc_toggle_notifs.left).max(3);
                                let rel = (x - plan.rc_toggle_notifs.left).clamp(0, w - 1);
                                let clicked_slot = ((rel * 3) / w).clamp(0, 2) as u8;
                                let picked = NotificationMode::from_index(clicked_slot);
                                if picked == st.val_notifications {
                                    st.val_notifications.cycle_next()
                                } else {
                                    picked
                                }
                            } else {
                                st.val_notifications.cycle_next()
                            };
                            match st.manager.set_notification_mode(next) {
                                Ok(()) => st.val_notifications = next,
                                Err(e) => st.set_banner(BannerKind::Error, e, 10),
                            }
                        } else if !matches!(spot, HotSpot::InputBox(_)) {
                            st.handle_hotspot_click(hwnd, spot);
                        }
                    }
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                }
                0
            }
            WM_RBUTTONUP => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    if st.view == ViewMode::Dashboard {
                        st.dash_drag = None;
                        let x = (l_param & 0xFFFF) as i16 as i32;
                        let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                        let plan = st.compute_dashboard_layout();
                        if pt_in_rect(plan.rc_list_clip, x, y) {
                            if let Some(row) = plan
                                .rows
                                .iter()
                                .find(|r| pt_in_rect(r.card_rc, x, y))
                            {
                                let row_idx = row.idx;
                                let mut spt = POINT { x, y };
                                unsafe {
                                    ClientToScreen(hwnd, &mut spt);
                                }
                                st.show_card_context_menu(hwnd, row_idx, spt);
                                return 0;
                            }
                        }
                    }
                }
                0
            }
            WM_CONTEXTMENU => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    if st.view == ViewMode::Dashboard && l_param == -1 {
                        if let Some(idx) = st.selected_row {
                            let plan = st.compute_dashboard_layout();
                            if let Some(row) = plan.rows.get(idx) {
                                let mut spt = POINT {
                                    x: row.card_rc.left + scale_dpi(40, st.effective_dpi()),
                                    y: row.card_rc.bottom - scale_dpi(8, st.effective_dpi()),
                                };
                                unsafe {
                                    ClientToScreen(hwnd, &mut spt);
                                }
                                st.show_card_context_menu(hwnd, idx, spt);
                                return 0;
                            }
                        }
                    }
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_KEYDOWN | WM_SYSKEYDOWN => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    if st.view == ViewMode::Dashboard && st.handle_dashboard_key(hwnd, w_param) {
                        return 0;
                    }
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_COMMAND => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let id = w_param & 0xFFFF;
                    let code = ((w_param >> 16) & 0xFFFF) as u16;
                    if code == EN_KILLFOCUS && id == IDC_EDIT_HOST {
                        if !st.apply_smart_address_if_needed() {
                            unsafe {
                                InvalidateRect(hwnd, core::ptr::null(), 0);
                            }
                        }
                        return 0;
                    }
                    if code == EN_SETFOCUS || code == EN_KILLFOCUS {
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                        return 0;
                    }
                    // Escape key (`IDCANCEL == 2`): return from EditProfile -> Dashboard, or close window
                    if id == 2 && code == 0 {
                        if st.banner.is_some() {
                            st.banner = None;
                            st.sync_edit_controls();
                        } else if matches!(st.view, ViewMode::EditProfile { .. }) {
                            let _ = st.try_leave_edit_profile(hwnd);
                        } else {
                            unsafe {
                                DestroyWindow(hwnd);
                            }
                        }
                        return 0;
                    }
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_CLOSE => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    if st.is_edit_form_dirty()
                        && !ask_yes_no(hwnd, t("modal.unsaved_body"), t("modal.unsaved_title"))
                    {
                        return 0;
                    }
                }
                unsafe {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_NCDESTROY => {
                SETTINGS_HWND.store(0, Ordering::Release);
                unsafe {
                    KillTimer(hwnd, TIMER_STATUS_REFRESH);
                    KillTimer(hwnd, TIMER_TOOLTIP_DELAY);
                    KillTimer(hwnd, TIMER_BUSY_SPINNER);
                }
                let raw =
                    unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) } as *mut SettingsState;
                if !raw.is_null() {
                    let mut st = unsafe { Box::from_raw(raw) };
                    if let Some(h) = st.pending_saved_height_logical.take() {
                        let _ = st.manager.set_settings_window_height_logical(h);
                    }
                    if let Some(cancel) = &st.oauth_cancel {
                        cancel.store(true, Ordering::Release);
                    }
                }
                trim_working_set();
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
        }
    })
}

// ─── Help Copy & Dialog Helpers ──────────────────────────────────────────────

fn mdns_protocol_to_backend(proto: MdnsStorageProtocol) -> ProfileBackendKind {
    match proto {
        MdnsStorageProtocol::Sftp => ProfileBackendKind::Sftp,
        MdnsStorageProtocol::Smb => ProfileBackendKind::Smb,
        MdnsStorageProtocol::WebDav | MdnsStorageProtocol::WebDavs => ProfileBackendKind::WebDav,
        MdnsStorageProtocol::Ftp | MdnsStorageProtocol::Ftps => ProfileBackendKind::Ftp,
        MdnsStorageProtocol::Nfs => ProfileBackendKind::Nfs,
    }
}

fn format_mdns_addr_display(svc: &DiscoveredLanService) -> String {
    let ip_s = match svc.ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    let path_s = svc.path.as_deref().unwrap_or("");
    format!("{ip_s}:{}{path_s}", svc.port)
}

fn backend_opt_help_copy(
    kind: ProfileBackendKind,
) -> (&'static str, &'static str, &'static str) {
    match kind {
        ProfileBackendKind::Sftp => (t("help.sftp.title"), t("help.sftp.short"), t("help.sftp.body")),
        ProfileBackendKind::Ftp => (t("help.ftp.title"), t("help.ftp.short"), t("help.ftp.body")),
        ProfileBackendKind::WebDav => (
            t("help.webdav.title"),
            t("help.webdav.short"),
            t("help.webdav.body"),
        ),
        ProfileBackendKind::S3 => (t("help.s3.title"), t("help.s3.short"), t("help.s3.body")),
        ProfileBackendKind::LocalFolder => (
            t("help.local.title"),
            t("help.local.short"),
            t("help.local.body"),
        ),
        ProfileBackendKind::Smb
        | ProfileBackendKind::Nfs
        | ProfileBackendKind::HttpDir
        | ProfileBackendKind::GoogleDrive
        | ProfileBackendKind::OneDrive
        | ProfileBackendKind::Dropbox => ("", "", ""),
    }
}

fn msg_box(hwnd: isize, text: &str, caption: &str, flags: u32) {
    let tw = to_wide(text);
    let cw = to_wide(caption);
    unsafe {
        MessageBoxW(hwnd, tw.as_ptr(), cw.as_ptr(), flags);
    }
}

fn ask_yes_no(hwnd: isize, text: &str, caption: &str) -> bool {
    let tw = to_wide(text);
    let cw = to_wide(caption);
    unsafe { MessageBoxW(hwnd, tw.as_ptr(), cw.as_ptr(), MB_YESNO | MB_ICONWARNING) == IDYES }
}

fn ask_yes_no_info(hwnd: isize, text: &str, caption: &str) -> bool {
    let tw = to_wide(text);
    let cw = to_wide(caption);
    unsafe { MessageBoxW(hwnd, tw.as_ptr(), cw.as_ptr(), MB_YESNO | MB_ICONINFORMATION) == IDYES }
}

// ─── Fluent Multi-Line DPAPI Secret Paste Modal (SSH Private Key / Tokens) ───

const SECRET_MODAL_CLASS: &str = "VeloMountSecretModalDlg";
static SECRET_MODAL_CLASS_REG: AtomicBool = AtomicBool::new(false);
const IDC_MODAL_EDIT: usize = 3101;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ModalHot {
    ApplyOk,
    Cancel,
}

struct SecretModalState {
    dpi: u32,
    palette: FluentPalette,
    fonts: FluentFonts,
    brushes: FluentBrushes,
    description: String,
    ed_text: isize,
    box_rc: RECT,
    btn_ok_rc: RECT,
    btn_cancel_rc: RECT,
    hovered: Option<ModalHot>,
    pressed: Option<ModalHot>,
    require_pem_header: bool,
    error_hint: Option<String>,
    result: Option<String>,
}

fn prompt_secret_modal(
    owner_hwnd: isize,
    app_icon: isize,
    title: &str,
    description: &str,
    require_pem_header: bool,
) -> Option<String> {
    prompt_modal_inner(owner_hwnd, app_icon, title, description, require_pem_header, "")
}

fn prompt_text_modal(
    owner_hwnd: isize,
    app_icon: isize,
    title: &str,
    description: &str,
    initial_text: &str,
) -> Option<String> {
    prompt_modal_inner(owner_hwnd, app_icon, title, description, false, initial_text)
}

fn prompt_modal_inner(
    owner_hwnd: isize,
    app_icon: isize,
    title: &str,
    description: &str,
    require_pem_header: bool,
    initial_text: &str,
) -> Option<String> {
    let h_inst = unsafe { GetModuleHandleW(core::ptr::null()) };
    let cls_w = to_wide(SECRET_MODAL_CLASS);

    if !SECRET_MODAL_CLASS_REG.swap(true, Ordering::SeqCst) {
        let wc = WNDCLASSEXW {
            cb_size: size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfn_wnd_proc: Some(secret_modal_proc),
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: h_inst,
            h_icon: app_icon,
            h_cursor: unsafe { LoadCursorW(0, IDC_ARROW) },
            hbr_background: 0,
            lpsz_menu_name: core::ptr::null(),
            lpsz_class_name: cls_w.as_ptr(),
            h_icon_sm: app_icon,
        };
        unsafe {
            RegisterClassExW(&wc);
        }
    }

    let dpi = unsafe {
        let d = if owner_hwnd != 0 {
            GetDpiForWindow(owner_hwnd)
        } else {
            GetDpiForSystem()
        };
        if d == 0 { 96 } else { d }
    };

    let client_w = 540;
    let client_h = if require_pem_header { 360 } else { 224 };
    let win_style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    let ex_style = WS_EX_DLGMODALFRAME;
    let mut frame = rect(0, 0, scale_dpi(client_w, dpi), scale_dpi(client_h, dpi));
    unsafe {
        AdjustWindowRectEx(&mut frame, win_style, 0, ex_style);
    }
    let w = frame.right - frame.left;
    let h = frame.bottom - frame.top;
    let x = ((unsafe { GetSystemMetrics(0) } - w) / 2).max(40);
    let y = ((unsafe { GetSystemMetrics(1) } - h) / 2).max(40);

    let title_w = to_wide(title);
    let dlg = unsafe {
        CreateWindowExW(
            ex_style,
            cls_w.as_ptr(),
            title_w.as_ptr(),
            win_style,
            x,
            y,
            w,
            h,
            owner_hwnd,
            0,
            h_inst,
            core::ptr::null_mut(),
        )
    };
    if dlg == 0 {
        return None;
    }

    let palette = FluentPalette::from_system();
    apply_win11_window_theme(dlg, &palette);
    let fonts = FluentFonts::new(dpi);
    let brushes = FluentBrushes::new(&palette);

    let box_h = if require_pem_header { 226 } else { 90 };
    let box_rc = rect_dpi(18, 66, 504, box_h, dpi);
    let btn_y = if require_pem_header { 308 } else { 172 };

    let edit_cls = to_wide("EDIT");
    let empty = [0u16];
    let pad = scale_dpi(8, dpi);
    let ed_text = unsafe {
        CreateWindowExW(
            0,
            edit_cls.as_ptr(),
            empty.as_ptr(),
            WS_CHILD
                | WS_VISIBLE
                | WS_TABSTOP
                | ES_MULTILINE
                | ES_AUTOVSCROLL
                | ES_AUTOHSCROLL
                | ES_WANTRETURN
                | WS_VSCROLL,
            box_rc.left + pad,
            box_rc.top + pad,
            (box_rc.right - box_rc.left) - pad * 2,
            (box_rc.bottom - box_rc.top) - pad * 2,
            dlg,
            IDC_MODAL_EDIT as isize,
            h_inst,
            core::ptr::null_mut(),
        )
    };
    if ed_text != 0 {
        unsafe {
            SendMessageW(ed_text, WM_SETFONT, fonts.body as usize, 1);
        }
        if !initial_text.is_empty() {
            set_control_text(ed_text, initial_text);
        }
    }

    let mut modal_state = Box::new(SecretModalState {
        dpi,
        palette,
        fonts,
        brushes,
        description: description.to_string(),
        ed_text,
        box_rc,
        btn_ok_rc: rect_dpi(282, btn_y, 130, 34, dpi),
        btn_cancel_rc: rect_dpi(420, btn_y, 102, 34, dpi),
        hovered: None,
        pressed: None,
        require_pem_header,
        error_hint: None,
        result: None,
    });
    let state_ptr: *mut SecretModalState = &mut *modal_state;
    unsafe {
        SetWindowLongPtrW(dlg, GWLP_USERDATA, state_ptr as isize);
        if owner_hwnd != 0 {
            EnableWindow(owner_hwnd, 0);
        }
        ShowWindow(dlg, SW_SHOW);
        UpdateWindow(dlg);
        SetForegroundWindow(dlg);
        SetFocus(ed_text);
    }

    let mut quit_code: Option<i32> = None;
    let mut msg = MSG::default();
    while unsafe { IsWindow(dlg) } != 0 {
        let r = unsafe { GetMessageW(&mut msg, 0, 0, 0) };
        if r == 0 {
            quit_code = Some(msg.w_param as i32);
            break;
        }
        if r < 0 {
            break;
        }
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    unsafe {
        if IsWindow(dlg) != 0 {
            SetWindowLongPtrW(dlg, GWLP_USERDATA, 0);
            DestroyWindow(dlg);
        }
        if owner_hwnd != 0 && IsWindow(owner_hwnd) != 0 {
            EnableWindow(owner_hwnd, 1);
            if quit_code.is_none() {
                SetForegroundWindow(owner_hwnd);
            }
        }
        if let Some(code) = quit_code {
            PostQuitMessage(code);
        }
    }
    modal_state.result
}

unsafe extern "system" fn secret_modal_proc(
    hwnd: isize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    catch_wndproc("secret_modal_proc", || {
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut SecretModalState;
        match msg {
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                if !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    let mut ps: PAINTSTRUCT = unsafe { zeroed() };
                    let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
                    if hdc != 0 {
                        let mut crc = RECT::default();
                        unsafe {
                            GetClientRect(hwnd, &mut crc);
                        }
                        if let Some(cv) = FluentCanvas::new(hdc, crc.right, crc.bottom) {
                            let p = &st.palette;
                            let d = st.dpi;
                            cv.fill_rect(crc, p.bg_window);
                            cv.draw_hline(0, crc.right, 0, p.border_divider);
                            cv.draw_text(
                                rect_dpi(20, 14, 500, 44, d),
                                &st.description,
                                st.fonts.body,
                                p.text_secondary,
                                DT_LEFT | DT_WORDBREAK,
                            );
                            let focused = unsafe { GetFocus() } == st.ed_text;
                            cv.draw_textbox_chrome(st.box_rc, focused, false, true, p, d);

                            if let Some(ref err) = st.error_hint {
                                cv.draw_text(
                                    rect(
                                        scale_dpi(20, d),
                                        st.btn_ok_rc.top,
                                        scale_dpi(254, d),
                                        scale_dpi(34, d),
                                    ),
                                    err,
                                    st.fonts.caption_bold,
                                    p.danger_text,
                                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                                );
                            }

                            cv.draw_button(
                                st.btn_ok_rc,
                                t("common.apply"),
                                ButtonStyle::Accent,
                                st.hovered == Some(ModalHot::ApplyOk),
                                st.pressed == Some(ModalHot::ApplyOk),
                                true,
                                st.fonts.body_bold,
                                p,
                                d,
                            );
                            cv.draw_button(
                                st.btn_cancel_rc,
                                t("common.cancel"),
                                ButtonStyle::Secondary,
                                st.hovered == Some(ModalHot::Cancel),
                                st.pressed == Some(ModalHot::Cancel),
                                true,
                                st.fonts.body,
                                p,
                                d,
                            );
                            cv.present_to(hdc);
                        }
                        unsafe {
                            EndPaint(hwnd, &ps);
                        }
                    }
                    return 0;
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_CTLCOLOREDIT => {
                if !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    let hdc = w_param as isize;
                    unsafe {
                        SetBkColor(hdc, st.palette.bg_input.to_colorref());
                        SetTextColor(hdc, st.palette.text_primary.to_colorref());
                    }
                    return st.brushes.input_bg;
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_MOUSEMOVE => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let x = (l_param & 0xFFFF) as i16 as i32;
                    let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                    let next = if pt_in_rect(st.btn_ok_rc, x, y) {
                        Some(ModalHot::ApplyOk)
                    } else if pt_in_rect(st.btn_cancel_rc, x, y) {
                        Some(ModalHot::Cancel)
                    } else {
                        None
                    };
                    if next != st.hovered {
                        st.hovered = next;
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                }
                0
            }
            WM_LBUTTONDOWN => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let x = (l_param & 0xFFFF) as i16 as i32;
                    let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                    st.pressed = if pt_in_rect(st.btn_ok_rc, x, y) {
                        Some(ModalHot::ApplyOk)
                    } else if pt_in_rect(st.btn_cancel_rc, x, y) {
                        Some(ModalHot::Cancel)
                    } else {
                        None
                    };
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                }
                0
            }
            WM_LBUTTONUP => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let x = (l_param & 0xFFFF) as i16 as i32;
                    let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                    let hit = if pt_in_rect(st.btn_ok_rc, x, y) {
                        Some(ModalHot::ApplyOk)
                    } else if pt_in_rect(st.btn_cancel_rc, x, y) {
                        Some(ModalHot::Cancel)
                    } else {
                        None
                    };
                    let was = st.pressed.take();
                    if let Some(action) = hit.filter(|_| hit == was) {
                        match action {
                            ModalHot::ApplyOk => {
                                let txt = get_control_text(st.ed_text);
                                let trimmed = txt.trim();
                                if st.require_pem_header
                                    && (!trimmed.starts_with("-----BEGIN ")
                                        || !trimmed.contains("PRIVATE KEY"))
                                {
                                    st.error_hint =
                                        Some(String::from(t("modal.inline_key_need_header")));
                                    unsafe {
                                        InvalidateRect(hwnd, core::ptr::null(), 0);
                                    }
                                    return 0;
                                }
                                st.result = Some(trimmed.to_string());
                                set_control_text(st.ed_text, "");
                                unsafe {
                                    DestroyWindow(hwnd);
                                }
                                return 0;
                            }
                            ModalHot::Cancel => {
                                set_control_text(st.ed_text, "");
                                unsafe {
                                    DestroyWindow(hwnd);
                                }
                                return 0;
                            }
                        }
                    }
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                }
                0
            }
            WM_CLOSE => {
                if !ptr.is_null() {
                    set_control_text(unsafe { &*ptr }.ed_text, "");
                }
                unsafe {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_NCDESTROY => unsafe {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                DefWindowProcW(hwnd, msg, w_param, l_param)
            },
            _ => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
        }
    })
}

/// Maximum number of individual vertical volume bars rendered inline inside a Dashboard card.
const MAX_INLINE_VOL_BARS: usize = 10;

fn compute_volume_chart_rect(widget_rc: RECT, d: u32) -> RECT {
    let pad_x = scale_dpi(6, d);
    let top_off = scale_dpi(22, d);
    let bot_pad = scale_dpi(5, d);
    RECT {
        left: widget_rc.left + pad_x,
        top: widget_rc.top + top_off,
        right: (widget_rc.right - pad_x).max(widget_rc.left + pad_x + 1),
        bottom: (widget_rc.bottom - bot_pad).max(widget_rc.top + top_off + 1),
    }
}

/// Computes `(bar_rects, gap_px)` for up to `MAX_INLINE_VOL_BARS` evenly spaced vertical slots.
fn compute_volume_bar_slots(chart_rc: RECT, volume_count: usize, d: u32) -> (Vec<RECT>, i32) {
    let slots = volume_count.min(MAX_INLINE_VOL_BARS);
    if slots == 0 {
        return (Vec::new(), 0);
    }
    let avail_w = (chart_rc.right - chart_rc.left).max(1);
    let gap = if slots >= 7 {
        scale_dpi(3, d).max(2)
    } else {
        scale_dpi(5, d).max(3)
    };
    let total_gaps = gap * (slots as i32 - 1);
    let usable = (avail_w - total_gaps).max(slots as i32);
    let raw_w = usable / slots as i32;
    let max_bar_w = scale_dpi(22, d);
    let min_bar_w = scale_dpi(7, d).max(4);
    let bar_w = raw_w.clamp(min_bar_w, max_bar_w);
    // When bars fill the full width (`raw_w < max_bar_w`), distribute the few remainder pixels
    // across the leading slots so the rightmost bar aligns flush with the right header label.
    let extra_px = if raw_w >= min_bar_w && raw_w < max_bar_w {
        (usable - bar_w * slots as i32).max(0) as usize
    } else {
        0
    };

    let mut rects = Vec::with_capacity(slots);
    let mut x = chart_rc.left;
    for i in 0..slots {
        let w = bar_w + i32::from(i < extra_px);
        let right = (x + w).min(chart_rc.right);
        rects.push(RECT {
            left: x,
            top: chart_rc.top,
            right,
            bottom: chart_rc.bottom,
        });
        x = right + gap;
    }
    (rects, gap)
}

/// Resolves which individual volume bar index (if any) lies beneath `(x, y)` inside `widget_rc`.
fn hit_test_volume_bar_index(
    widget_rc: RECT,
    volume_count: usize,
    x: i32,
    y: i32,
    d: u32,
) -> Option<usize> {
    if !pt_in_rect(widget_rc, x, y) || volume_count == 0 {
        return None;
    }
    if volume_count == 1 {
        return Some(0);
    }
    let chart_rc = compute_volume_chart_rect(widget_rc, d);
    if y < chart_rc.top - scale_dpi(2, d) {
        return None;
    }
    let (slots, gap) = compute_volume_bar_slots(chart_rc, volume_count, d);
    let bar_count = if volume_count > MAX_INLINE_VOL_BARS {
        MAX_INLINE_VOL_BARS - 1
    } else {
        slots.len()
    };
    let half_gap = (gap + 1) / 2;
    for (idx, rc) in slots.iter().take(bar_count).enumerate() {
        if x >= rc.left - half_gap && x <= rc.right + half_gap {
            return Some(idx);
        }
    }
    None
}

fn volume_usage_fill_color(used_pct: f32, is_dark: bool, hovered: bool) -> Color {
    if used_pct >= 90.0 {
        if is_dark {
            if hovered {
                Color::rgb(238, 132, 140)
            } else {
                Color::rgb(224, 108, 117)
            }
        } else if hovered {
            Color::rgb(220, 96, 106)
        } else {
            Color::rgb(204, 78, 88)
        }
    } else if used_pct >= 80.0 {
        if is_dark {
            if hovered {
                Color::rgb(255, 214, 102)
            } else {
                Color::rgb(246, 195, 67)
            }
        } else if hovered {
            Color::rgb(224, 102, 32)
        } else {
            Color::rgb(202, 80, 16)
        }
    } else if is_dark {
        if hovered {
            Color::rgb(138, 222, 255)
        } else {
            Color::rgb(96, 205, 255)
        }
    } else if hovered {
        Color::rgb(24, 128, 218)
    } else {
        Color::rgb(0, 103, 192)
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_inline_volume_widget(
    cv: &FluentCanvas,
    widget_rc: RECT,
    report: &VolumeSpaceReport,
    hovered_bar: Option<usize>,
    is_widget_hovered: bool,
    fonts: &FluentFonts,
    p: &FluentPalette,
    d: u32,
) {
    if report.volumes.is_empty() {
        return;
    }

    if is_widget_hovered {
        let bg = if p.is_dark {
            Color::rgba(255, 255, 255, 11)
        } else {
            Color::rgba(0, 0, 0, 8)
        };
        let bd = if p.is_dark {
            Color::rgba(255, 255, 255, 22)
        } else {
            Color::rgba(0, 0, 0, 18)
        };
        cv.draw_card(widget_rc, scale_dpi(6, d) as f32, bg, bd);
    }

    let pad_x = scale_dpi(6, d);
    let inner_left = widget_rc.left + pad_x;
    let inner_w = (widget_rc.right - widget_rc.left - pad_x * 2).max(16);
    let free_s = format_human_bytes(report.summary.free_bytes);
    let free_label = tf("vol.inline_free", &[("free", free_s.as_str())]);

    if report.volumes.len() == 1 {
        let vol = &report.volumes[0];
        let used = vol.total_bytes.saturating_sub(vol.free_bytes.min(vol.total_bytes));
        let pct = if vol.total_bytes > 0 {
            ((used as f64 / vol.total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32
        } else {
            0.0
        };
        let pct_s = format!("{}%", pct.round() as u32);
        let pct_w = (cv.measure_text_width(&pct_s, fonts.caption) + scale_dpi(4, d))
            .clamp(scale_dpi(26, d), inner_w / 2);
        let free_w = (inner_w - pct_w - scale_dpi(4, d)).max(20);

        cv.draw_text(
            rect(
                inner_left,
                widget_rc.top + scale_dpi(3, d),
                free_w,
                scale_dpi(15, d),
            ),
            &free_label,
            fonts.caption_bold,
            p.text_primary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        cv.draw_text(
            rect(
                inner_left + (inner_w - pct_w).max(0),
                widget_rc.top + scale_dpi(3, d),
                pct_w,
                scale_dpi(15, d),
            ),
            &pct_s,
            fonts.caption,
            p.text_muted,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );

        // Sleek horizontal Fluent progress bar
        let bar_y = (widget_rc.top + scale_dpi(23, d)) as f32;
        let bar_h = scale_dpi(6, d).max(4) as f32;
        let bar_r = bar_h * 0.5;
        let (track_col, track_bd) = if p.is_dark {
            (Color::rgba(255, 255, 255, 48), Color::rgba(255, 255, 255, 28))
        } else {
            (Color::rgba(0, 0, 0, 36), Color::rgba(0, 0, 0, 22))
        };
        cv.fill_round_rect_f(
            inner_left as f32,
            bar_y,
            inner_w as f32,
            bar_h,
            bar_r,
            track_col,
        );
        cv.stroke_round_rect_f(
            inner_left as f32 + 0.5,
            bar_y + 0.5,
            (inner_w as f32 - 1.0).max(1.0),
            (bar_h - 1.0).max(1.0),
            (bar_r - 0.5).max(0.5),
            track_bd,
            1.0,
        );
        if used > 0 {
            let min_fill = scale_dpi(4, d).max(3) as f32;
            let fill_w = ((inner_w as f32) * (pct / 100.0))
                .round()
                .clamp(min_fill, inner_w as f32);
            cv.fill_round_rect_f(
                inner_left as f32,
                bar_y,
                fill_w,
                bar_h,
                bar_r,
                volume_usage_fill_color(pct, p.is_dark, is_widget_hovered),
            );
        }

        let total_s = format_human_bytes(vol.total_bytes);
        let total_label = tf("vol.inline_total", &[("total", total_s.as_str())]);
        cv.draw_text(
            rect(
                inner_left,
                widget_rc.top + scale_dpi(33, d),
                inner_w,
                scale_dpi(14, d),
            ),
            &total_label,
            fonts.caption,
            p.text_muted,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        return;
    }

    // Multi-volume mode (2..=N volumes): top summary + vertical capsule column chart
    let cnt_s = report.volumes.len().to_string();
    let cnt_label = tf("vol.inline_count", &[("count", cnt_s.as_str())]);
    let cnt_w = (cv.measure_text_width(&cnt_label, fonts.caption) + scale_dpi(4, d))
        .clamp(scale_dpi(28, d), inner_w / 2);
    let free_w = (inner_w - cnt_w - scale_dpi(4, d)).max(24);
    cv.draw_text(
        rect(
            inner_left,
            widget_rc.top + scale_dpi(3, d),
            free_w,
            scale_dpi(15, d),
        ),
        &free_label,
        fonts.caption_bold,
        p.text_primary,
        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
    cv.draw_text(
        rect(
            inner_left + (inner_w - cnt_w).max(0),
            widget_rc.top + scale_dpi(3, d),
            cnt_w,
            scale_dpi(15, d),
        ),
        &cnt_label,
        fonts.caption,
        p.text_muted,
        DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
    );

    let chart_rc = compute_volume_chart_rect(widget_rc, d);
    let (slots, _) = compute_volume_bar_slots(chart_rc, report.volumes.len(), d);
    let overflow = report.volumes.len() > MAX_INLINE_VOL_BARS;
    let bar_count = if overflow {
        MAX_INLINE_VOL_BARS - 1
    } else {
        slots.len()
    };
    let bar_r = scale_dpi(3, d).max(2) as f32;

    for (idx, &bar_rc) in slots.iter().take(bar_count).enumerate() {
        let vol = &report.volumes[idx];
        let used = vol.total_bytes.saturating_sub(vol.free_bytes.min(vol.total_bytes));
        let pct = if vol.total_bytes > 0 {
            ((used as f64 / vol.total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32
        } else {
            0.0
        };
        let is_bar_hov = hovered_bar == Some(idx);
        let bx = bar_rc.left as f32;
        let by = bar_rc.top as f32;
        let bw = (bar_rc.right - bar_rc.left) as f32;
        let bh = (bar_rc.bottom - bar_rc.top) as f32;

        let track_col = if p.is_dark {
            Color::rgba(255, 255, 255, if is_bar_hov { 48 } else { 32 })
        } else {
            Color::rgba(0, 0, 0, if is_bar_hov { 38 } else { 26 })
        };
        cv.fill_round_rect_f(bx, by, bw, bh, bar_r, track_col);

        let min_fill = if used > 0 {
            scale_dpi(4, d).max(3) as f32
        } else {
            scale_dpi(2, d).max(2) as f32
        };
        let fill_h = (bh * (pct / 100.0)).round().clamp(min_fill, bh);
        let fill_y = (bar_rc.bottom as f32) - fill_h;
        let fill_col = volume_usage_fill_color(pct, p.is_dark, is_bar_hov);
        cv.fill_round_rect_f(bx, fill_y, bw, fill_h, bar_r.min(fill_h * 0.5), fill_col);

        if is_bar_hov {
            let outline = if p.is_dark {
                Color::rgba(255, 255, 255, 115)
            } else {
                Color::rgba(0, 0, 0, 75)
            };
            cv.stroke_round_rect_f(bx, by, bw, bh, bar_r, outline, 1.0);
        }
    }

    if overflow {
        if let Some(&last_rc) = slots.last() {
            let extra = report.volumes.len() - bar_count;
            let more_s = format!("+{extra}");
            cv.draw_text(
                last_rc,
                &more_s,
                fonts.caption,
                p.text_muted,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::win32_ui::{init_modern_visual_styles_and_dpi, GWL_STYLE};

    fn is_ctrl_visible(hwnd: isize) -> bool {
        let style = unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) } as u32;
        (style & WS_VISIBLE) != 0
    }

    fn rects_overlap(a: RECT, b: RECT) -> bool {
        a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top
    }

    #[test]
    fn dashboard_and_edit_view_align_cleanly_across_all_backends_banner_and_accordion_states() {
        let _ui_guard = crate::i18n::test_ui_locale_lock();
        let prev_lang = crate::i18n::current_preference();
        init_modern_visual_styles_and_dpi();
        let manager = MountManager::new(AppConfig::default());
        let hwnd = create_settings_window_inner(manager, 0, false);
        assert_ne!(hwnd, 0);

        let st_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut SettingsState;
        assert!(!st_ptr.is_null());
        let st = unsafe { &mut *st_ptr };
        let d = st.effective_dpi();

        // 0. Custom `WM_NCCALCSIZE` produces exact `CLIENT_W x CLIENT_H` client dimensions
        //    and routes unified title bar hit-testing (`HTSYSMENU`, `HTCAPTION`, `HTCLIENT`).
        let mut crc = RECT::default();
        unsafe {
            GetClientRect(hwnd, &mut crc);
        }
        assert_eq!(crc.right, scale_dpi(CLIENT_W, d));
        assert_eq!(crc.bottom, scale_dpi(CLIENT_H, d));
        assert_eq!(st.hit_test_nc_zone(scale_dpi(20, d), scale_dpi(20, d)), HTSYSMENU);
        assert_eq!(st.hit_test_nc_zone(scale_dpi(90, d), scale_dpi(20, d)), HTCAPTION); // Title area drag
        assert_eq!(st.hit_test_nc_zone(scale_dpi(258, d), scale_dpi(20, d)), HTCAPTION); // Open drag gap
        assert_eq!(st.hit_test_nc_zone(scale_dpi(320, d), scale_dpi(20, d)), HTCLIENT); // + Add Drive
        assert_eq!(st.hit_test_nc_zone(scale_dpi(440, d), scale_dpi(20, d)), HTCLIENT); // Tools menu
        assert_eq!(st.hit_test_nc_zone(scale_dpi(520, d), scale_dpi(20, d)), HTCLIENT); // Feedback
        assert_eq!(st.hit_test_nc_zone(scale_dpi(710, d), scale_dpi(20, d)), HTCLIENT); // Minimize `—`
        assert_eq!(st.hit_test_nc_zone(scale_dpi(756, d), scale_dpi(20, d)), HTCLIENT); // Close `✕`

        // 1. Dashboard view initially hides ALL child EDIT boxes & bottom bar controls never overlap
        assert_eq!(st.view, ViewMode::Dashboard);
        assert!(!is_ctrl_visible(st.ed_name));
        assert!(!is_ctrl_visible(st.ed_host));
        let dash = st.compute_dashboard_layout();
        assert!(!rects_overlap(dash.rc_btn_add, dash.rc_btn_tools));
        assert!(!rects_overlap(dash.rc_btn_tools, dash.rc_btn_feedback));
        assert!(!rects_overlap(dash.rc_btn_feedback, dash.rc_btn_about));
        assert!(!rects_overlap(dash.rc_toggle_startup, dash.rc_toggle_notifs));
        assert!(!rects_overlap(dash.rc_toggle_notifs, dash.rc_lang_dropdown));
        if let Some(wf) = dash.rc_winfsp_btn {
            assert!(!rects_overlap(wf, dash.rc_lang_dropdown));
        }

        // 2. Switch to EditProfile view and test every locale × backend × banner × accordion state
        st.enter_edit_profile(DriveProfile::default(), true);
        st.val_automount = true;
        st.val_automount_delay_secs = 15;
        for loc in crate::i18n::SUPPORTED_LOCALES {
            let lang_code = loc.code;
            crate::i18n::set_language_preference(lang_code);
            st.refresh_fonts_if_locale_changed();
            for with_banner in [false, true] {
                if with_banner {
                    st.set_banner(BannerKind::Info, t("banner.testing_connection"), 30);
                } else {
                    st.banner = None;
                }
                for advanced in [false, true] {
                    st.advanced_open = advanced;
                    for kind in [
                        ProfileBackendKind::Sftp,
                        ProfileBackendKind::Ftp,
                        ProfileBackendKind::WebDav,
                        ProfileBackendKind::Smb,
                        ProfileBackendKind::Nfs,
                        ProfileBackendKind::HttpDir,
                        ProfileBackendKind::S3,
                        ProfileBackendKind::OneDrive,
                        ProfileBackendKind::Dropbox,
                        ProfileBackendKind::GoogleDrive,
                        ProfileBackendKind::LocalFolder,
                    ] {
                        st.sel_backend_idx = backend_kind_to_index(kind);
                        st.editing_profile.backend_kind = kind;
                        st.sel_auth_idx = 1; // Exercise SFTP key-file row too
                        st.populate_backend_fields();
                        st.sync_edit_controls();

                        let plan = st.compute_edit_layout(true);
                        let footer_top = scale_dpi(558, st.effective_dpi());
                        assert!(
                            plan.rc_adv_card.bottom <= footer_top,
                            "Advanced card overflowed footer on {kind:?} (lang={lang_code}, banner={with_banner}, adv={advanced}): {} > {footer_top}",
                            plan.rc_adv_card.bottom
                        );

                        let mut active_boxes: Vec<RECT> = Vec::new();
                        for ep in &plan.edits {
                            assert_eq!(is_ctrl_visible(ep.hwnd), ep.visible);
                            if ep.visible {
                                for prev in &active_boxes {
                                    assert!(
                                        !rects_overlap(*prev, ep.box_rc),
                                        "Overlapping EDIT boxes on {kind:?} (lang={lang_code}, banner={with_banner}, adv={advanced})"
                                    );
                                }
                                active_boxes.push(ep.box_rc);
                            }
                        }
                        for btn in &plan.buttons {
                            for prev in &active_boxes {
                                assert!(
                                    !rects_overlap(*prev, btn.rc),
                                    "Button {:?} overlapped EDIT box on {kind:?} (lang={lang_code}, banner={with_banner}, adv={advanced})",
                                    btn.spot
                                );
                            }
                        }
                        if let Some(delay_dd) = plan
                            .dropdowns
                            .iter()
                            .find(|dd| dd.spot == HotSpot::DropAutoMountDelay)
                        {
                            assert!(
                                !rects_overlap(delay_dd.box_rc, plan.rc_toggle_automount)
                                    && !rects_overlap(delay_dd.box_rc, plan.rc_toggle_readonly)
                                    && delay_dd.box_rc.right < scale_dpi(334, st.effective_dpi()),
                                "Auto-mount delay dropdown must sit cleanly between toggle and divider"
                            );
                        } else {
                            panic!("DropAutoMountDelay must be present when val_automount is true");
                        }
                        assert_eq!(is_ctrl_visible(st.ed_cache_mib), advanced);
                    }
                }
            }
        }

        // 3. Returning to Dashboard hides all EDITs again
        st.enter_dashboard();
        assert!(!is_ctrl_visible(st.ed_name));

        crate::i18n::set_language_preference(&prev_lang);
        unsafe {
            DestroyWindow(hwnd);
        }
        assert_eq!(settings_window_hwnd(), 0);
    }

    #[test]
    fn all_localized_buttons_and_labels_fit_without_clipping() {
        let _ui_guard = crate::i18n::test_ui_locale_lock();
        let prev_lang = crate::i18n::current_preference();
        init_modern_visual_styles_and_dpi();
        let manager = MountManager::new(AppConfig::default());
        let hwnd = create_settings_window_inner(manager, 0, false);
        assert_ne!(hwnd, 0);

        let st_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut SettingsState;
        let st = unsafe { &mut *st_ptr };
        let d = st.effective_dpi();
        let cv = FluentCanvas::new(0, scale_dpi(CLIENT_W, d), scale_dpi(CLIENT_H, d))
            .expect("offscreen canvas must initialize");

        let failures = std::cell::RefCell::new(Vec::<String>::new());
        let check_text_fits = |ctx: &str, rc: RECT, label: &str, font: isize, pad_px: i32| {
            let text_w = cv.measure_text_width(label, font);
            let need = scale_dpi(pad_px, d) + text_w;
            let have = rc.right - rc.left;
            if need > have {
                failures.borrow_mut().push(format!(
                    "[{ctx}] text '{label}' clips: need {need}px > box {have}px"
                ));
            }
        };

        for loc in crate::i18n::SUPPORTED_LOCALES {
            crate::i18n::set_language_preference(loc.code);
            st.refresh_fonts_if_locale_changed();
            let f_body = st.fonts.body;
            let f_body_bold = st.fonts.body_bold;
            let check_icon_btn_fits = |ctx: &str, rc: RECT, label: &str, bold: bool| {
                let font = if bold { f_body_bold } else { f_body };
                let text_w = cv.measure_text_width(label, font);
                let need = scale_dpi(6 + 16 + 5 + 6, d) + text_w;
                let have = rc.right - rc.left;
                if need > have {
                    failures.borrow_mut().push(format!(
                        "[{ctx}] icon+text button '{label}' clips: need {need}px > box {have}px"
                    ));
                }
            };
            let dash = st.compute_dashboard_layout();

            // Dashboard header & empty state
            check_icon_btn_fits(loc.code, dash.rc_btn_add, t("dash.add_drive"), true);
            check_icon_btn_fits(loc.code, dash.rc_btn_tools, t("dash.tools"), false);
            check_icon_btn_fits(loc.code, dash.rc_btn_feedback, t("dash.feedback"), false);
            check_icon_btn_fits(loc.code, dash.rc_btn_about, t("dash.about"), false);
            check_text_fits(
                loc.code,
                rect_dpi(134, 11, 114, 20, d),
                &tf("dash.connected_pill", &[("count", "10")]),
                st.fonts.caption_bold,
                8,
            );
            if let Some(empty_rc) = dash.rc_empty_add {
                check_icon_btn_fits(loc.code, empty_rc, t("dash.empty_add"), true);
            }

            // Dashboard drive row action button (including spinner-offset busy label)
            let row_mount_rc = rect_dpi(500, 0, 112, 34, d);
            check_icon_btn_fits(loc.code, row_mount_rc, t("dash.btn_connect"), true);
            check_icon_btn_fits(loc.code, row_mount_rc, t("dash.btn_disconnect"), true);
            check_text_fits(
                loc.code,
                rect_dpi(0, 0, 73, 34, d),
                t("dash.btn_busy"),
                st.fonts.caption_bold,
                4,
            );

            // Dashboard bottom bar labels & WinFsp / Language controls
            check_text_fits(loc.code, rect_dpi(38, 548, 170, 46, d), t("dash.opt_startup"), st.fonts.body, 4);
            for notif_key in ["dash.opt_notif_off", "dash.opt_notif_errors", "dash.opt_notif_all"] {
                check_text_fits(loc.code, dash.rc_notif_label, t(notif_key), st.fonts.body, 4);
            }
            check_text_fits(loc.code, rect_dpi(504, 557, 116, 28, d), t("dash.winfsp_setup"), st.fonts.caption_bold, 8);
            check_text_fits(loc.code, dash.rc_lang_dropdown, &current_selector_label(), st.fonts.body, 36);

            // EditProfile titlebar, cards, buttons, labels, and footer across all 10 backends
            st.enter_edit_profile(DriveProfile::default(), false);
            st.advanced_open = true;
            for kind in [
                ProfileBackendKind::Sftp,
                ProfileBackendKind::Ftp,
                ProfileBackendKind::WebDav,
                ProfileBackendKind::Smb,
                ProfileBackendKind::Nfs,
                ProfileBackendKind::HttpDir,
                ProfileBackendKind::S3,
                ProfileBackendKind::OneDrive,
                ProfileBackendKind::Dropbox,
                ProfileBackendKind::GoogleDrive,
                ProfileBackendKind::LocalFolder,
            ] {
                st.sel_backend_idx = backend_kind_to_index(kind);
                st.editing_profile.backend_kind = kind;
                st.sel_auth_idx = if kind == ProfileBackendKind::Sftp { 2 } else { 1 };
                st.populate_backend_fields();
                let plan = st.compute_edit_layout(false);
                let tag = format!("{}:{kind:?}", loc.code);

                check_icon_btn_fits(&tag, plan.rc_back, t("common.back"), false);
                check_icon_btn_fits(&tag, plan.rc_test_conn, t("edit.test_conn"), false);
                check_icon_btn_fits(&tag, plan.rc_test_conn, t("edit.test_busy"), false);
                if let Some(dup_rc) = plan.rc_duplicate {
                    check_icon_btn_fits(&tag, dup_rc, t("common.duplicate"), false);
                }
                check_text_fits(&tag, rect_dpi(146, 0, 156, TITLEBAR_H, d), t("edit.title_new"), st.fonts.section, 2);
                check_text_fits(&tag, rect_dpi(146, 0, 156, TITLEBAR_H, d), t("edit.title_existing"), st.fonts.section, 2);
                let (ptag, _, _, _) = backend_visual_spec(kind, false);
                check_text_fits(&tag, rect_dpi(330, 10, 92, 22, d), ptag, st.fonts.caption_bold, 6);

                for lbl in &plan.row_labels {
                    check_text_fits(&tag, lbl.rc, lbl.text, st.fonts.body, 4);
                }
                for btn in &plan.buttons {
                    if !btn.icon.is_empty() {
                        check_icon_btn_fits(&tag, btn.rc, &btn.label, btn.bold);
                    } else {
                        let f = if btn.bold { st.fonts.body_bold } else { st.fonts.body };
                        check_text_fits(&tag, btn.rc, &btn.label, f, 8);
                    }
                }
                if let Some((opt_title, _, _)) = plan.adv_opt_switch {
                    check_text_fits(&tag, rect_dpi(434, 0, 224, 28, d), opt_title, st.fonts.body, 4);
                    check_text_fits(&tag, rect_dpi(200, 0, 226, 28, d), t("hint.explorer_label"), st.fonts.body, 18);
                }
                for &(inline_tag, tag_rc) in &plan.adv_inline_tags {
                    check_text_fits(&tag, tag_rc, inline_tag, st.fonts.caption, 2);
                }
                for btn in &plan.footer_buttons {
                    if !btn.icon.is_empty() {
                        check_icon_btn_fits(&tag, btn.rc, &btn.label, btn.bold);
                    } else {
                        let f = if btn.bold { st.fonts.body_bold } else { st.fonts.body };
                        check_text_fits(&tag, btn.rc, &btn.label, f, 8);
                    }
                }
            }

            // Mounted footer buttons (`Save & Reconnect` + `Save` + `Back`), OAuth cancel button, Card 2 option labels & About buttons
            check_icon_btn_fits(
                loc.code,
                rect_dpi(406, 567, 170, 32, d),
                t("edit.save_reconnect"),
                true,
            );
            check_text_fits(
                loc.code,
                rect_dpi(584, 567, 84, 32, d),
                t("common.save"),
                st.fonts.body_bold,
                8,
            );
            check_text_fits(loc.code, rect_dpi(676, 567, 82, 32, d), t("common.back"), st.fonts.body, 8);
            check_text_fits(
                loc.code,
                rect_dpi(0, 0, 108, 28, d),
                t("edit.test_busy"),
                st.fonts.body,
                4,
            );
            check_icon_btn_fits(
                loc.code,
                rect_dpi(636, 0, 104, 28, d),
                t("edit.btn.discover_lan"),
                false,
            );
            check_text_fits(
                loc.code,
                rect_dpi(0, 0, 73, 28, d),
                t("edit.btn.discover_lan_busy"),
                st.fonts.body,
                2,
            );
            // ActivityLogWindow buttons
            check_icon_btn_fits(
                loc.code,
                rect_dpi(318, 392, 134, 32, d),
                t("alog.btn_copy"),
                false,
            );
            check_icon_btn_fits(
                loc.code,
                rect_dpi(460, 392, 108, 32, d),
                t("alog.btn_clear"),
                false,
            );
            check_text_fits(
                loc.code,
                rect_dpi(576, 392, 86, 32, d),
                t("common.ok"),
                st.fonts.body_bold,
                8,
            );
            check_icon_btn_fits(loc.code, rect_dpi(200, 0, 248, 28, d), t("edit.btn.oauth_cancel"), true);
            check_text_fits(loc.code, rect_dpi(200, 0, 92, 28, d), t("common.drive_auto_short"), st.fonts.body, 36);
            check_text_fits(loc.code, rect_dpi(200, 0, 92, 28, d), "Z:", st.fonts.body, 36);
            check_text_fits(loc.code, rect_dpi(300, 0, 154, 28, d), t("mount_mode.network"), st.fonts.body, 36);
            check_text_fits(loc.code, rect_dpi(300, 0, 154, 28, d), t("mount_mode.local_disk"), st.fonts.body, 36);
            check_text_fits(loc.code, rect_dpi(34, 0, 160, 42, d), t("edit.opt.auto_mount"), st.fonts.body, 4);
            check_text_fits(loc.code, rect_dpi(246, 0, 78, 26, d), t("edit.opt.delay_immediate"), st.fonts.body, 36);
            let max_delay_lbl = format_delay_chip(MAX_AUTO_MOUNT_DELAY_SECS);
            check_text_fits(loc.code, rect_dpi(246, 0, 78, 26, d), &max_delay_lbl, st.fonts.body, 36);
            check_text_fits(loc.code, rect_dpi(346, 0, 144, 42, d), t("edit.opt.read_only"), st.fonts.body, 4);
            check_text_fits(loc.code, rect_dpi(558, 0, 112, 42, d), t("edit.opt.file_lock"), st.fonts.body, 4);
            check_text_fits(loc.code, rect_dpi(368, 23, 122, 26, d), t("about.btn_check_update"), st.fonts.caption_bold, 8);
            check_text_fits(loc.code, rect_dpi(368, 23, 122, 26, d), t("about.btn_checking_update"), st.fonts.caption_bold, 8);
            check_text_fits(loc.code, rect_dpi(18, 292, 134, 34, d), t("about.btn_velomount_github"), st.fonts.body, 8);
            check_text_fits(loc.code, rect_dpi(158, 292, 118, 34, d), t("about.btn_feedback"), st.fonts.body, 8);
            check_text_fits(loc.code, rect_dpi(282, 292, 116, 34, d), t("about.btn_github"), st.fonts.body, 8);
            check_text_fits(loc.code, rect_dpi(406, 292, 96, 34, d), t("common.ok"), st.fonts.body_bold, 8);

            st.enter_dashboard();
        }

        crate::i18n::set_language_preference(&prev_lang);
        unsafe {
            DestroyWindow(hwnd);
        }
        assert_eq!(settings_window_hwnd(), 0);
        let failures = failures.into_inner();
        assert!(
            failures.is_empty(),
            "Clipped UI text found:\n{}",
            failures.join("\n")
        );
    }

    #[test]
    #[ignore = "regenerates docs/assets/*.png screenshots on demand"]
    fn render_readme_screenshots() {
        use crate::fluent_ui::Color;
        use std::path::PathBuf;

        let prev_lang = crate::i18n::current_preference();
        init_modern_visual_styles_and_dpi();
        let manager = MountManager::new(AppConfig::default());
        let hwnd = create_settings_window_inner(manager, 0, false);
        assert_ne!(hwnd, 0);

        let st_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut SettingsState;
        let st = unsafe { &mut *st_ptr };

        let saved_hwnd = st.hwnd_self;
        let render_dpi: u32 = 120; // Crisp 125% HiDPI (975 x 760)
        st.hwnd_self = 0;
        st.dpi = render_dpi;
        st.window_active = true;
        st.palette = FluentPalette::dark();
        st.fonts = FluentFonts::new(render_dpi);
        st.brushes = FluentBrushes::new(&st.palette);
        st.val_win_startup = true;
        st.val_notifications = NotificationMode::ErrorsOnly;

        let w_px = scale_dpi(CLIENT_W, render_dpi);
        let h_px = scale_dpi(CLIENT_H, render_dpi);
        let corner_r = scale_dpi(8, render_dpi) as f32;
        let frame_border = Color::rgb(64, 64, 64);

        let assets_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("docs")
            .join("assets");

        for (lang_code, is_ko) in [("en", false), ("ko", true)] {
            crate::i18n::set_language_preference(lang_code);
            st.fonts = FluentFonts::new(render_dpi);

            let p_sftp = DriveProfile {
                id: String::from("demo-sftp"),
                name: String::from(if is_ko {
                    "집 시놀로지 NAS (SFTP)"
                } else {
                    "Home Synology NAS"
                }),
                drive_letter: String::from("Z:"),
                volume_label: String::new(),
                backend_kind: ProfileBackendKind::Sftp,
                sftp_host: String::from("192.168.1.10"),
                sftp_port: 22,
                sftp_user: String::from("admin"),
                remote_root: String::from("/volume1/media"),
                auto_mount: true,
                read_only: false,
                encrypted_secret_hex: String::from("01"),
                ..DriveProfile::default()
            };
            let p_webdav = DriveProfile {
                id: String::from("demo-webdav"),
                name: String::from(if is_ko {
                    "작업실 Nextcloud (WebDAVS)"
                } else {
                    "Studio Nextcloud WebDAVS"
                }),
                drive_letter: String::from("W:"),
                backend_kind: ProfileBackendKind::WebDav,
                webdav_endpoint: String::from("https://192.168.1.10:5006/dav"),
                webdav_user: String::from("creator"),
                remote_root: String::from("/projects"),
                ..DriveProfile::default()
            };
            let p_r2 = DriveProfile {
                id: String::from("demo-s3"),
                name: String::from(if is_ko {
                    "Cloudflare R2 아카이브"
                } else {
                    "Cloudflare R2 Archive"
                }),
                drive_letter: String::from("R:"),
                backend_kind: ProfileBackendKind::S3,
                s3_region: String::from("auto"),
                s3_bucket: String::from("studio-archive"),
                remote_root: String::from("/backups"),
                read_only: true,
                ..DriveProfile::default()
            };
            let p_onedrive = DriveProfile {
                id: String::from("demo-od"),
                name: String::from(if is_ko {
                    "개인 OneDrive 클라우드"
                } else {
                    "Personal OneDrive"
                }),
                drive_letter: String::from("O:"),
                backend_kind: ProfileBackendKind::OneDrive,
                remote_root: String::from("/Documents"),
                encrypted_oauth_refresh_token_hex: String::from("01"),
                ..DriveProfile::default()
            };

            // 1. Render Dashboard Screenshot
            st.view = ViewMode::Dashboard;
            st.banner = None;
            st.rows = vec![
                (
                    p_sftp.clone(),
                    MountState::Mounted {
                        drive: String::from("Z:"),
                    },
                ),
                (
                    p_webdav,
                    MountState::Mounted {
                        drive: String::from("W:"),
                    },
                ),
                (p_r2, MountState::Stopped),
                (p_onedrive, MountState::Stopped),
            ];

            let cv_dash = FluentCanvas::new(0, w_px, h_px).expect("dashboard canvas");
            cv_dash.fill_rect(rect(0, 0, w_px, h_px), st.palette.bg_window);
            st.paint_dashboard(&cv_dash);
            cv_dash.draw_pill_badge(
                rect_dpi(134, 11, 114, 20, render_dpi),
                &tf("dash.connected_pill", &[("count", "2")]),
                st.palette.success_soft_bg,
                st.palette.success_text,
                st.fonts.caption_bold,
            );
            cv_dash
                .save_rounded_window_png(
                    &assets_dir.join(format!("dashboard-{lang_code}.png")),
                    corner_r,
                    frame_border,
                )
                .expect("save dashboard png");

            // 2. Render EditProfile (SFTP + Connection Verified Banner + Advanced Open) Screenshot
            st.rows = vec![(p_sftp.clone(), MountState::Stopped)];
            st.load_profile_into_form(p_sftp);
            // Clear local machine path so screenshots never embed the developer's local Windows username
            set_control_text(st.ed_hostkey_val, "");
            st.view = ViewMode::EditProfile { is_new: false };
            st.advanced_open = true;
            let detail = tf(
                "conn.sftp_summary",
                &[("cipher", "aes256-gcm@openssh.com"), ("ms", "3")],
            );
            st.banner = Some(InlineBanner {
                kind: BannerKind::Success,
                text: tf("banner.test_success", &[("detail", detail.as_str())]),
                expires_at: Instant::now() + Duration::from_secs(60),
            });

            let cv_edit = FluentCanvas::new(0, w_px, h_px).expect("edit canvas");
            cv_edit.fill_rect(rect(0, 0, w_px, h_px), st.palette.bg_window);
            st.paint_edit_profile(&cv_edit, false);

            // Overlay the text inside visible child EDIT boxes (since Win32 child EDIT HWNDs paint separately)
            let plan = st.compute_edit_layout(false);
            let pad_x = scale_dpi(9, render_dpi);
            for ep in &plan.edits {
                if !ep.visible {
                    continue;
                }
                let raw_txt = get_control_text(ep.hwnd);
                let (display_txt, col) = if ep.hwnd == st.ed_secret {
                    (String::from("••••••••••••"), st.palette.text_primary)
                } else if !raw_txt.is_empty() {
                    (
                        raw_txt,
                        if ep.read_only {
                            st.palette.text_secondary
                        } else {
                            st.palette.text_primary
                        },
                    )
                } else if ep.hwnd == st.ed_label {
                    (
                        String::from(t("hint.explorer_label")),
                        st.palette.text_muted,
                    )
                } else if ep.hwnd == st.ed_hostkey_val {
                    (
                        String::from(t("hint.known_hosts")),
                        st.palette.text_muted,
                    )
                } else {
                    (String::new(), st.palette.text_muted)
                };
                if !display_txt.is_empty() {
                    let inner_rc = RECT {
                        left: ep.box_rc.left + pad_x,
                        top: ep.box_rc.top,
                        right: (ep.box_rc.right - pad_x).max(ep.box_rc.left + pad_x),
                        bottom: ep.box_rc.bottom,
                    };
                    cv_edit.draw_text(
                        inner_rc,
                        &display_txt,
                        st.fonts.body,
                        col,
                        DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                    );
                }
            }

            cv_edit
                .save_rounded_window_png(
                    &assets_dir.join(format!("edit-profile-{lang_code}.png")),
                    corner_r,
                    frame_border,
                )
                .expect("save edit-profile png");
        }

        st.hwnd_self = saved_hwnd;
        crate::i18n::set_language_preference(&prev_lang);
        unsafe {
            DestroyWindow(hwnd);
        }
    }

    /// Runs LIVE end-to-end TLS security tests for all 4 scenarios (Public Untrusted,
    /// Fingerprint Changed, WebPKI Downgrade Blocked, LAN Trusted Prompt + Auto-Reconnect)
    /// and captures real Windows 11 dialog & banner screenshots into `VELOMOUNT_TLS_SHOT_DIR`.
    #[test]
    #[ignore = "runs live network TLS verification and captures screenshots on demand"]
    fn capture_tls_security_screenshots() {
        use crate::config::default_known_tls_certs_path;
        use std::path::PathBuf;
        use velomount_core::TlsRejectKind;

        #[link(name = "user32")]
        extern "system" {
            fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> isize;
            fn GetDlgItem(h_dlg: isize, n_id_dlg_item: i32) -> isize;
            fn SetForegroundWindow(hwnd: isize) -> i32;
            fn SetWindowTextW(hwnd: isize, lp_string: *const u16) -> i32;
        }

        const IDOK_USIZE: usize = 1;
        const IDCANCEL_USIZE: usize = 2;
        const IDYES_USIZE: usize = 6;
        const IDNO: usize = 7;

        let out_dir = std::env::var("VELOMOUNT_TLS_SHOT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("..")
                    .join("..")
                    .join("docs")
                    .join("assets")
            });
        std::fs::create_dir_all(&out_dir).unwrap();
        let lan_url = std::env::var("VELOMOUNT_TLS_LAN_URL")
            .expect("set VELOMOUNT_TLS_LAN_URL to local self-signed HTTPS URL");

        let _ui_guard = crate::i18n::test_ui_locale_lock();
        let prev_lang = crate::i18n::current_preference();
        init_modern_visual_styles_and_dpi();

        let store_path = default_known_tls_certs_path();
        if let Some(p) = store_path.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        let _ = std::fs::remove_file(&store_path);

        let spawn_dialog_capturer =
            |expected_title: String, out_png: PathBuf, click_btn: usize, english_buttons: bool| {
                std::thread::spawn(move || {
                    let cls_w = to_wide("#32770");
                    let title_w = to_wide(&expected_title);
                    let deadline = Instant::now() + Duration::from_secs(10);
                    let mut found = 0isize;
                    while Instant::now() < deadline {
                        let h = unsafe { FindWindowW(cls_w.as_ptr(), title_w.as_ptr()) };
                        if h != 0 {
                            found = h;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(40));
                    }
                    assert_ne!(found, 0, "did not find MessageBoxW titled '{expected_title}'");
                    if english_buttons {
                        for (id, label) in [
                            (IDYES_USIZE as i32, "&Yes"),
                            (IDNO as i32, "&No"),
                            (IDOK_USIZE as i32, "OK"),
                            (IDCANCEL_USIZE as i32, "OK"),
                        ] {
                            let h_btn = unsafe { GetDlgItem(found, id) };
                            if h_btn != 0 {
                                let w = to_wide(label);
                                unsafe {
                                    SetWindowTextW(h_btn, w.as_ptr());
                                }
                            }
                        }
                    }
                    unsafe {
                        SetForegroundWindow(found);
                    }
                    std::thread::sleep(Duration::from_millis(280));
                    FluentCanvas::capture_live_window_png(found, &out_png)
                        .expect("capture MessageBoxW png");
                    std::thread::sleep(Duration::from_millis(80));
                    unsafe {
                        if click_btn == IDOK_USIZE {
                            // Win32 MB_OK assigns IDCANCEL (2) to its single OK button.
                            let h_ok = GetDlgItem(found, IDOK_USIZE as i32);
                            let h_cancel = GetDlgItem(found, IDCANCEL_USIZE as i32);
                            if h_cancel != 0 {
                                let _ = PostMessageW(found, WM_COMMAND, IDCANCEL_USIZE, h_cancel);
                            } else if h_ok != 0 {
                                let _ = PostMessageW(found, WM_COMMAND, IDOK_USIZE, h_ok);
                            } else {
                                let _ = PostMessageW(found, WM_CLOSE, 0, 0);
                            }
                        } else {
                            let h_btn = GetDlgItem(found, click_btn as i32);
                            let _ = PostMessageW(found, WM_COMMAND, click_btn, h_btn);
                        }
                    }
                })
            };

        let pub_prof = DriveProfile {
            id: String::from("tls-test-pub"),
            name: String::from("Public HTTPS Test (badssl)"),
            backend_kind: ProfileBackendKind::HttpDir,
            http_endpoint: String::from("https://self-signed.badssl.com/"),
            tls_trust_mode: TlsTrustKind::TrustOnFirstUse,
            ..DriveProfile::default()
        };

        // ─── Live Network Probes (Run once against real TLS endpoints) ───
        // 1. Public Untrusted Self-Signed Cert (`self-signed.badssl.com:443`)
        let fail1 = test_profile_connection_detailed(&pub_prof)
            .expect_err("Test 1 must reject unpinned public self-signed cert");
        let rej1 = fail1.tls_rejection.expect("Test 1 must carry TlsCertRejection");
        assert_eq!(rej1.kind, TlsRejectKind::UntrustedNew);
        assert!(!rej1.is_private_network);
        assert!(is_promptable_tls_rejection(&rej1));
        println!("[Test 1] LIVE public self-signed rejected: {} ({})", rej1.host, rej1.actual_sha256);

        // 2. Fingerprint Changed / MITM Warning (`self-signed.badssl.com:443`)
        std::fs::write(
            &store_path,
            "[self-signed.badssl.com]:443 SHA256:k9mP4xQ2rT7vL1nW8yB5cF3hJ0dS6eU9aG2kR4qZ7wM=\n",
        )
        .unwrap();
        let fail2 = test_profile_connection_detailed(&pub_prof)
            .expect_err("Test 2 must reject changed fingerprint");
        let rej2 = fail2.tls_rejection.expect("Test 2 must carry TlsCertRejection");
        assert!(
            matches!(rej2.kind, TlsRejectKind::FingerprintChanged { .. }),
            "expected FingerprintChanged, got {:?}",
            rej2.kind
        );
        assert!(is_promptable_tls_rejection(&rej2));
        println!("[Test 2] LIVE fingerprint mismatch detected: got {}", rej2.actual_sha256);

        // 3. WebPKI -> Self-Signed Downgrade HARD BLOCK (`untrusted-root.badssl.com:443`)
        let downgrade_prof = DriveProfile {
            id: String::from("tls-test-downgrade"),
            name: String::from("Cloud HTTPS (Downgrade Blocked)"),
            backend_kind: ProfileBackendKind::HttpDir,
            http_endpoint: String::from("https://untrusted-root.badssl.com/"),
            tls_trust_mode: TlsTrustKind::TrustOnFirstUse,
            ..DriveProfile::default()
        };
        std::fs::write(&store_path, "[untrusted-root.badssl.com]:443 WEBPKI\n").unwrap();
        let fail3 = test_profile_connection_detailed(&downgrade_prof)
            .expect_err("Test 3 must hard-block WebPKI downgrade");
        let rej3 = fail3.tls_rejection.unwrap_or_else(|| {
            panic!("Test 3 must carry TlsCertRejection, got error: {}", fail3.message)
        });
        assert_eq!(rej3.kind, TlsRejectKind::WebPkiDowngrade);
        assert!(
            !is_promptable_tls_rejection(&rej3),
            "WebPKI downgrade must NEVER allow interactive YES/NO prompt"
        );
        println!("[Test 3] LIVE WebPKI downgrade HARD-BLOCKED: {}", fail3.message);

        // 4. Trusted LAN NAS First Connect (`127.0.0.1:18443`)
        let _ = std::fs::remove_file(&store_path);
        let lan_prof = DriveProfile {
            id: String::from("tls-test-lan"),
            name: String::from("Home Synology NAS (HTTPS)"),
            backend_kind: ProfileBackendKind::HttpDir,
            http_endpoint: lan_url,
            tls_trust_mode: TlsTrustKind::TrustOnFirstUse,
            ..DriveProfile::default()
        };
        let fail4 = test_profile_connection_detailed(&lan_prof)
            .expect_err("Test 4 must prompt before trusting new LAN self-signed cert");
        let rej4 = fail4.tls_rejection.expect("Test 4 must carry TlsCertRejection");
        assert_eq!(rej4.kind, TlsRejectKind::UntrustedNew);
        assert!(rej4.is_private_network);
        assert!(is_promptable_tls_rejection(&rej4));
        println!("[Test 4] LIVE LAN self-signed prompted: {}:{} ({})", rej4.host, rej4.port, rej4.actual_sha256);

        // ─── Capture Native Windows 11 Dialogs in Both English (`en`) and Korean (`ko`) ───
        for lang_code in ["en", "ko"] {
            crate::i18n::set_language_preference(lang_code);
            let en_btns = lang_code == "en";

            // Scenario 1: Public Untrusted
            let cap1 = spawn_dialog_capturer(
                String::from(t("tls.prompt.public_title")),
                out_dir.join(format!("tls-public-warning-{lang_code}.png")),
                IDNO,
                en_btns,
            );
            let approved1 = prompt_tls_certificate_trust(0, &rej1).unwrap();
            cap1.join().unwrap();
            assert!(!approved1);

            // Scenario 2: Fingerprint Changed
            let cap2 = spawn_dialog_capturer(
                String::from(t("tls.prompt.changed_title")),
                out_dir.join(format!("tls-fingerprint-changed-{lang_code}.png")),
                IDNO,
                en_btns,
            );
            let approved2 = prompt_tls_certificate_trust(0, &rej2).unwrap();
            cap2.join().unwrap();
            assert!(!approved2);

            // Scenario 3: WebPKI Downgrade Hard-Block (OK-only red-X dialog)
            let cap3 = spawn_dialog_capturer(
                String::from(t("tls.err.webpki_downgrade_title")),
                out_dir.join(format!("tls-webpki-downgrade-{lang_code}.png")),
                IDOK_USIZE,
                en_btns,
            );
            show_tls_downgrade_blocked_alert(0, &rej3);
            cap3.join().unwrap();

            // Scenario 4: LAN Trusted Environment Prompt (click YES on final iteration to verify live retry!)
            let click_btn = if lang_code == "ko" { IDYES_USIZE } else { IDNO };
            let cap4 = spawn_dialog_capturer(
                String::from(t("tls.prompt.lan_title")),
                out_dir.join(format!("tls-lan-prompt-{lang_code}.png")),
                click_btn,
                en_btns,
            );
            let approved4 = prompt_tls_certificate_trust(0, &rej4).unwrap();
            cap4.join().unwrap();
            assert_eq!(approved4, lang_code == "ko");
        }

        // Verify live retry against LAN server succeeds cleanly immediately after YES approval!
        let ok4 = test_profile_connection_detailed(&lan_prof)
            .expect("Test 4 retry after YES approval must connect cleanly");
        assert!(
            ok4.status_bar_summary.contains("TLS: SHA256:"),
            "expected TLS fingerprint in summary, got: {}",
            ok4.status_bar_summary
        );
        println!("[Test 4b] LIVE LAN retry SUCCEEDED: {}", ok4.status_bar_summary);

        crate::i18n::set_language_preference(&prev_lang);
    }

    #[test]
    fn dashboard_scrollbar_tooltips_vertical_resize_and_keyboard_navigation_work_cleanly() {
        let _ui_guard = crate::i18n::test_ui_locale_lock();
        let prev_lang = crate::i18n::current_preference();
        crate::i18n::set_language_preference("ko");
        init_modern_visual_styles_and_dpi();

        let manager = MountManager::new(AppConfig::default());
        let hwnd = create_settings_window_inner(manager, 0, false);
        assert_ne!(hwnd, 0);

        let st_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut SettingsState;
        let st = unsafe { &mut *st_ptr };
        let d = st.effective_dpi();

        // Populate 8 rows (1 mounted, 1 errored, 6 stopped) to trigger overflow scrollbar
        st.rows = (0..8)
            .map(|i| {
                let prof = DriveProfile {
                    id: format!("dash-ux-{i}"),
                    name: format!("테스트 드라이브 #{i}"),
                    drive_letter: String::from("Z:"),
                    ..DriveProfile::default()
                };
                let state = match i {
                    0 => MountState::Mounted {
                        drive: String::from("Z:"),
                    },
                    1 => MountState::Error(String::from(
                        "서버 호스트 키 지문이 이전 기록과 일치하지 않습니다.",
                    )),
                    _ => MountState::Stopped,
                };
                (prof, state)
            })
            .collect();

        let plan = st.compute_dashboard_layout();
        assert!(plan.max_scroll_logical > 0, "8 rows must exceed 608px viewport");
        let thumb_rc = plan
            .rc_scroll_thumb
            .expect("overflowing dashboard must expose scrollbar thumb");
        assert!(!rects_overlap(plan.rows[0].card_rc, plan.rc_scroll_track));
        assert_eq!(
            st.hit_test(
                (thumb_rc.left + thumb_rc.right) / 2,
                (thumb_rc.top + thumb_rc.bottom) / 2
            ),
            Some(HotSpot::DashScrollThumb)
        );

        // Hover tooltips: disabled Delete on mounted row 0, disabled Open on stopped row 2, full Error on row 1
        let r0_del = plan.rows[0].btn_delete;
        let (k_del_dis, _, tip_del_dis) = st
            .resolve_tooltip((r0_del.left + r0_del.right) / 2, (r0_del.top + r0_del.bottom) / 2)
            .expect("mounted row disabled delete button must explain why");
        assert_eq!(k_del_dis, TooltipKey::DisabledDelete(0));
        assert!(tip_del_dis.contains("연결을 먼저 끊은 뒤"));

        let r2_open = plan.rows[2].btn_explore;
        let (k_open_dis, _, tip_open_dis) = st
            .resolve_tooltip(
                (r2_open.left + r2_open.right) / 2,
                (r2_open.top + r2_open.bottom) / 2,
            )
            .expect("stopped row disabled open button must explain why");
        assert_eq!(k_open_dis, TooltipKey::DisabledExplore(2));
        assert!(tip_open_dis.contains("탐색기"));

        let r1 = &plan.rows[1];
        let (_, _, err_tip) = st
            .resolve_tooltip(
                r1.card_rc.left + scale_dpi(120, d),
                r1.card_rc.top + scale_dpi(48, d),
            )
            .expect("error status line must show full error tooltip");
        assert!(err_tip.contains("일치하지 않습니다"));

        // Drag-drop slot calculation
        assert_eq!(st.compute_drop_slot(plan.rows[0].card_rc.top + 2), 0);
        assert_eq!(
            st.compute_drop_slot((plan.rows[2].card_rc.top + plan.rows[2].card_rc.bottom) / 2 + 4),
            3
        );

        // Keyboard arrow navigation & automatic scroll tracking
        assert!(st.handle_dashboard_key(hwnd, VK_END));
        assert_eq!(st.selected_row, Some(7));
        assert!(st.dash_scroll > 0, "VK_END must auto-scroll to reveal last card");
        assert!(st.handle_dashboard_key(hwnd, VK_HOME));
        assert_eq!(st.selected_row, Some(0));
        assert_eq!(st.dash_scroll, 0);

        // Vertical window resize expands viewport while keeping width strictly locked to CLIENT_W
        let (fixed_w, taller_h) = outer_size_for_client(d, CLIENT_W, CLIENT_H + 220);
        unsafe {
            SetWindowPos(
                hwnd,
                0,
                0,
                0,
                fixed_w + scale_dpi(140, d), // Attempt wider width -> WM_GETMINMAXINFO locks it
                taller_h,
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        let mut crc = RECT::default();
        unsafe {
            GetClientRect(hwnd, &mut crc);
        }
        assert_eq!(
            crc.right,
            scale_dpi(CLIENT_W, d),
            "horizontal width must remain locked to CLIENT_W"
        );
        assert!(
            crc.bottom > scale_dpi(CLIENT_H, d),
            "vertical client height must expand cleanly"
        );
        let tall_plan = st.compute_dashboard_layout();
        assert!(
            tall_plan.rc_scroll_thumb.is_none(),
            "taller resized window fits all 8 cards without needing a scrollbar"
        );
        assert!(tall_plan.rc_bottom_bar.top > plan.rc_bottom_bar.top);

        crate::i18n::set_language_preference(&prev_lang);
        unsafe {
            DestroyWindow(hwnd);
        }
        assert_eq!(settings_window_hwnd(), 0);
    }

    #[test]
    fn tooltip_popup_is_owned_above_child_edits_preserves_focus_and_destroys_cleanly() {
        use crate::win32_ui::{
            GetWindowRect, PrintWindow, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TRANSPARENT,
        };
        const GWL_EXSTYLE: i32 = -20;

        let _ui_guard = crate::i18n::test_ui_locale_lock();
        let prev_lang = crate::i18n::current_preference();
        crate::i18n::set_language_preference("ko");
        init_modern_visual_styles_and_dpi();

        let dump_opt = std::env::var("VELOMOUNT_DUMP_VERIFY_PNG").ok();
        let manager = MountManager::new(AppConfig::default());
        // Stay hidden during normal `cargo test` so windows never flash on the developer's desktop!
        let hwnd = create_settings_window_inner(manager, 0, dump_opt.is_some());
        assert_ne!(hwnd, 0);

        let st_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut SettingsState;
        let st = unsafe { &mut *st_ptr };
        st.window_active = true;

        // Reproduce the exact scenario from the user's screenshot:
        // SFTP EditProfile with Advanced expanded (`256` & `8` child EDIT HWNDs visible right below `[?]`)
        st.enter_edit_profile(DriveProfile::default(), false);
        st.advanced_open = true;
        st.sync_edit_controls();
        unsafe {
            SetFocus(st.ed_cache_mib);
        }
        assert!(is_ctrl_visible(st.ed_cache_mib));
        assert!(is_ctrl_visible(st.ed_concurrency));
        let focus_before = unsafe { GetFocus() };

        let plan = st.compute_edit_layout(false);
        let (_, _, help_rc) = plan
            .adv_opt_switch
            .expect("SFTP advanced card must expose low-spec [?] button");
        let hx = (help_rc.left + help_rc.right) / 2;
        let hy = (help_rc.top + help_rc.bottom) / 2;

        // Trigger hover + fire tooltip delay timer
        st.update_hover_tooltip(hwnd, hx, hy);
        unsafe {
            SendMessageW(hwnd, WM_TIMER, TIMER_TOOLTIP_DELAY, 0);
        }

        let tip_h = st.tooltip_popup.hwnd();
        assert_ne!(tip_h, 0, "tooltip must materialize as an independent WS_POPUP HWND");
        assert!(is_ctrl_visible(tip_h), "tooltip popup HWND must be visible");

        // 1. Verify exact Win32 style / Z-order flags preventing child EDIT punch-through
        let tip_style = unsafe { GetWindowLongPtrW(tip_h, GWL_STYLE) } as u32;
        let tip_ex = unsafe { GetWindowLongPtrW(tip_h, GWL_EXSTYLE) } as u32;
        assert_ne!(tip_style & crate::win32_ui::WS_POPUP, 0);
        assert_ne!(tip_ex & WS_EX_NOACTIVATE, 0, "tooltip must never steal focus");
        assert_ne!(tip_ex & WS_EX_TRANSPARENT, 0, "tooltip must pass mouse hit-testing through");
        assert_ne!(tip_ex & WS_EX_TOOLWINDOW, 0, "tooltip must hide from taskbar/Alt-Tab");
        assert_eq!(
            unsafe { IsChild(hwnd, tip_h) },
            0,
            "tooltip must NOT be a child HWND clipped by parent's WS_CLIPCHILDREN"
        );

        // 2. Showing the tooltip must never steal keyboard focus from the child EDIT box
        assert_eq!(unsafe { GetFocus() }, focus_before);

        // 3. Verify geometry: tooltip stays horizontally inside the owner window frame and sits above EDITs
        let mut main_scr = RECT::default();
        let mut tip_scr = RECT::default();
        let mut ed_scr = RECT::default();
        unsafe {
            GetWindowRect(hwnd, &mut main_scr);
            GetWindowRect(tip_h, &mut tip_scr);
            GetWindowRect(st.ed_concurrency, &mut ed_scr);
        }
        assert!(
            tip_scr.left >= main_scr.left && tip_scr.right <= main_scr.right,
            "tooltip for right-edge [?] must clamp cleanly within parent window bounds: tip={:?} main={:?}",
            (tip_scr.left, tip_scr.right),
            (main_scr.left, main_scr.right)
        );
        assert!(
            rects_overlap(tip_scr, ed_scr),
            "tooltip popup naturally sits over the concurrency EDIT row in screen space"
        );

        // 4. Verify `PrintWindow` rendering of the independent tooltip popup succeeds cleanly
        let tip_w = tip_scr.right - tip_scr.left;
        let tip_h_px = tip_scr.bottom - tip_scr.top;
        assert!(tip_w > 120 && tip_h_px >= 24);
        let tip_cv = FluentCanvas::new(0, tip_w, tip_h_px).expect("tooltip capture canvas");
        let pw_ok = unsafe { PrintWindow(tip_h, tip_cv.hdc, 2) };
        assert_ne!(pw_ok, 0, "PrintWindow(PW_RENDERFULLCONTENT) on tooltip popup must succeed");

        // Optional isolated window-only composite dump (`PrintWindow` ONLY — never touches desktop DC)
        if let Some(dump_path) = dump_opt {
            unsafe {
                UpdateWindow(hwnd);
                UpdateWindow(tip_h);
            }
            let mw = main_scr.right - main_scr.left;
            let mh = main_scr.bottom - main_scr.top;
            if let Some(comp_cv) = FluentCanvas::new(0, mw, mh) {
                unsafe {
                    let _ = PrintWindow(hwnd, comp_cv.hdc, 2);
                    let _ = PrintWindow(tip_h, tip_cv.hdc, 2);
                    let _ = crate::win32_ui::BitBlt(
                        comp_cv.hdc,
                        tip_scr.left - main_scr.left,
                        tip_scr.top - main_scr.top,
                        tip_w,
                        tip_h_px,
                        tip_cv.hdc,
                        0,
                        0,
                        crate::win32_ui::SRCCOPY,
                    );
                }
                let _ = comp_cv.save_rounded_window_png(
                    std::path::Path::new(&dump_path),
                    0.0,
                    crate::fluent_ui::Color::rgb(64, 64, 64),
                );
            }

            // Also capture Dashboard with 8 drives (slim scrollbar + selected row + disabled Delete tooltip)
            if let Ok(dash_dump) = std::env::var("VELOMOUNT_DUMP_DASH_PNG") {
                st.enter_dashboard();
                st.rows = (0..8)
                    .map(|i| {
                        let p = DriveProfile {
                            id: format!("d-{i}"),
                            name: format!("시놀로지 NAS 볼륨 #{i}"),
                            drive_letter: String::from("Z:"),
                            sftp_host: String::from("192.168.1.10"),
                            sftp_user: String::from("admin"),
                            remote_root: String::from("/volume1/media"),
                            ..DriveProfile::default()
                        };
                        let s = if i == 0 {
                            MountState::Mounted {
                                drive: String::from("Z:"),
                            }
                        } else if i == 1 {
                            MountState::Error(String::from("연결 시간 초과 (192.168.1.10:22)"))
                        } else {
                            MountState::Stopped
                        };
                        (p, s)
                    })
                    .collect();
                st.selected_row = Some(0);
                let dplan = st.compute_dashboard_layout();
                let del0 = dplan.rows[0].btn_delete;
                st.update_hover_tooltip(
                    hwnd,
                    (del0.left + del0.right) / 2,
                    (del0.top + del0.bottom) / 2,
                );
                unsafe {
                    InvalidateRect(hwnd, core::ptr::null(), 0);
                    UpdateWindow(hwnd);
                    SendMessageW(hwnd, WM_TIMER, TIMER_TOOLTIP_DELAY, 0);
                }
                let dt_h = st.tooltip_popup.hwnd();
                let mut dt_scr = RECT::default();
                unsafe {
                    UpdateWindow(dt_h);
                    GetWindowRect(dt_h, &mut dt_scr);
                }
                let dw = dt_scr.right - dt_scr.left;
                let dh = dt_scr.bottom - dt_scr.top;
                if let (Some(d_comp), Some(dt_cv)) =
                    (FluentCanvas::new(0, mw, mh), FluentCanvas::new(0, dw, dh))
                {
                    unsafe {
                        let _ = PrintWindow(hwnd, d_comp.hdc, 2);
                        let _ = PrintWindow(dt_h, dt_cv.hdc, 2);
                        let _ = crate::win32_ui::BitBlt(
                            d_comp.hdc,
                            dt_scr.left - main_scr.left,
                            dt_scr.top - main_scr.top,
                            dw,
                            dh,
                            dt_cv.hdc,
                            0,
                            0,
                            crate::win32_ui::SRCCOPY,
                        );
                    }
                    let _ = d_comp.save_rounded_window_png(
                        std::path::Path::new(&dash_dump),
                        0.0,
                        crate::fluent_ui::Color::rgb(64, 64, 64),
                    );
                }
            }
        }

        // 5. Dismissing hides popup; destroying parent SettingsWindow destroys popup HWND (zero leak)
        st.dismiss_tooltip();
        assert!(!is_ctrl_visible(tip_h));
        crate::i18n::set_language_preference(&prev_lang);
        unsafe {
            DestroyWindow(hwnd);
        }
        assert_eq!(
            unsafe { IsWindow(tip_h) },
            0,
            "closing SettingsWindow must destroy the owned tooltip popup HWND completely"
        );
    }

    #[test]
    fn phase_b_auto_name_smart_address_eye_toggle_dirty_check_reconnect_and_spinners_work_cleanly()
    {
        use crate::popup_menu::{
            compute_popup_menu_metrics, paint_popup_menu_canvas, PopupPaintState,
        };
        use crate::win32_ui::{GetWindowRect, PrintWindow};

        let _ui_guard = crate::i18n::test_ui_locale_lock();
        let prev_lang = crate::i18n::current_preference();
        crate::i18n::set_language_preference("ko");
        init_modern_visual_styles_and_dpi();

        let verify_dir = std::env::var("VELOMOUNT_VERIFY_UI_DIR").ok();
        let manager = MountManager::new(AppConfig::default());
        let hwnd = create_settings_window_inner(manager, 0, verify_dir.is_some());
        assert_ne!(hwnd, 0);

        let st_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut SettingsState;
        let st = unsafe { &mut *st_ptr };
        let d = st.effective_dpi();

        // 1. Entering `+ Add Drive` clears default literal `"새 원격 드라이브"` and starts clean (not dirty)
        st.enter_edit_profile(DriveProfile::default(), true);
        assert_eq!(
            get_control_text(st.ed_name),
            "",
            "new profile must start with an empty name box instead of literal placeholder text"
        );
        assert!(!st.is_edit_form_dirty(), "freshly opened form must not be dirty");
        assert!(
            !st.spinner_timer_active,
            "idle form must not run spinner timer (0% idle CPU)"
        );

        // 2. Smart URI auto-parser splits `sftp://user@host:2222/volume1/media` into individual boxes
        //    and leaving `ed_name` blank auto-generates `"192.168.219.102 (SFTP)"`
        set_control_text(
            st.ed_host,
            "sftp://nana41na@192.168.219.102:2222/volume1/media",
        );
        assert!(st.is_edit_form_dirty(), "typing host must mark form dirty");
        assert!(st.apply_smart_address_if_needed());
        assert_eq!(get_control_text(st.ed_host), "192.168.219.102");
        assert_eq!(get_control_text(st.ed_port), "2222");
        assert_eq!(get_control_text(st.ed_user), "nana41na");
        assert_eq!(get_control_text(st.ed_path_or_root), "/volume1/media");
        assert!(
            !st.apply_smart_address_if_needed(),
            "already-split plain host must be idempotent"
        );

        set_control_text(st.ed_secret, "top_secret_pw!");
        let draft = st
            .collect_draft_profile(hwnd, false)
            .expect("draft collection must succeed with auto-generated drive name");
        assert_eq!(draft.name, "192.168.219.102 (SFTP)");
        assert_eq!(draft.sftp_port, 2222);
        assert_eq!(draft.remote_root, "/volume1/media");

        // 3. Pasting a Windows UNC path while on SFTP switches backend to SMB and fills share & subpath
        set_control_text(st.ed_host, r"\\192.168.1.10\Media\Movies");
        assert!(st.apply_smart_address_if_needed());
        assert_eq!(st.current_backend(), ProfileBackendKind::Smb);
        assert_eq!(get_control_text(st.ed_host), "192.168.1.10");
        assert_eq!(get_control_text(st.ed_keypath), "Media");
        assert_eq!(get_control_text(st.ed_path_or_root), "/Movies");

        // 4. Password reveal eye button (`BtnToggleSecretReveal`) never overlaps `ed_secret` child HWND
        //    and toggles `EM_GETPASSWORDCHAR` cleanly
        let plan_smb = st.compute_edit_layout(true);
        let eye_rc = plan_smb
            .rc_secret_eye
            .expect("visible secret field must expose password eye button");
        let mut ed_sec_scr = RECT::default();
        let mut eye_tl = POINT {
            x: eye_rc.left,
            y: eye_rc.top,
        };
        unsafe {
            GetWindowRect(st.ed_secret, &mut ed_sec_scr);
            ClientToScreen(hwnd, &mut eye_tl);
        }
        assert!(
            ed_sec_scr.right <= eye_tl.x,
            "child ed_secret HWND right ({}) must end before eye button left ({})",
            ed_sec_scr.right,
            eye_tl.x
        );

        let masked_before = unsafe { SendMessageW(st.ed_secret, EM_GETPASSWORDCHAR, 0, 0) };
        assert_ne!(masked_before, 0, "ed_secret must start masked");
        st.handle_hotspot_click(hwnd, HotSpot::BtnToggleSecretReveal);
        assert!(st.secret_revealed);
        assert_eq!(
            unsafe { SendMessageW(st.ed_secret, EM_GETPASSWORDCHAR, 0, 0) },
            0,
            "clicking eye button must reveal typed password"
        );

        // 5. Remote folder browser button (`BtnBrowseRoot`) exists across all 10 backends
        for kind in [
            ProfileBackendKind::Sftp,
            ProfileBackendKind::Ftp,
            ProfileBackendKind::WebDav,
            ProfileBackendKind::Smb,
            ProfileBackendKind::Nfs,
            ProfileBackendKind::HttpDir,
            ProfileBackendKind::S3,
            ProfileBackendKind::OneDrive,
            ProfileBackendKind::Dropbox,
            ProfileBackendKind::GoogleDrive,
            ProfileBackendKind::LocalFolder,
        ] {
            st.sel_backend_idx = backend_kind_to_index(kind);
            st.editing_profile.backend_kind = kind;
            let p = st.compute_edit_layout(false);
            assert!(
                p.buttons.iter().any(|b| b.spot == HotSpot::BtnBrowseRoot),
                "{kind:?} must expose [Browse] button on its start path row"
            );
        }

        // 6. Mounted drive footer exposes `[저장 후 재연결]` (`EditSaveAndReconnect`) + `[저장]` + `[목록으로]`,
        //    and busy connection test activates & cleans up the spinner timer
        let mounted_prof = DriveProfile {
            id: String::from("mounted-sftp-1"),
            name: String::from("192.168.219.102 (SFTP)"),
            drive_letter: String::from("Z:"),
            backend_kind: ProfileBackendKind::Sftp,
            sftp_host: String::from("192.168.219.102"),
            sftp_port: 22,
            sftp_user: String::from("nana41na"),
            remote_root: String::from("/volume1/media"),
            encrypted_secret_hex: String::from("01"),
            ..DriveProfile::default()
        };
        st.enter_edit_profile(mounted_prof.clone(), false);
        assert!(
            !st.secret_revealed,
            "loading another profile must automatically re-mask ed_secret"
        );
        st.rows = vec![(
            mounted_prof,
            MountState::Mounted {
                drive: String::from("Z:"),
            },
        )];
        let mounted_plan = st.compute_edit_layout(false);
        assert_eq!(mounted_plan.footer_buttons.len(), 3);
        assert_eq!(
            mounted_plan.footer_buttons[0].spot,
            HotSpot::EditSaveAndReconnect
        );
        assert!(!rects_overlap(
            mounted_plan.footer_buttons[0].rc,
            mounted_plan.footer_buttons[1].rc
        ));
        assert!(!rects_overlap(
            mounted_plan.footer_buttons[1].rc,
            mounted_plan.footer_buttons[2].rc
        ));

        st.test_conn_busy = true;
        st.sync_spinner_timer();
        assert!(st.spinner_timer_active);
        st.test_conn_busy = false;
        st.sync_spinner_timer();
        assert!(!st.spinner_timer_active);

        // Optional isolated visual render dump for verification (`VELOMOUNT_VERIFY_UI_DIR`)
        if let Some(dir_str) = verify_dir {
            let dir = std::path::PathBuf::from(dir_str);
            let _ = std::fs::create_dir_all(&dir);

            // (a) PrintWindow capture of Mounted EditProfile with `[폴더 선택]` + `👁` eye + `[저장 후 재연결]` + active spinner
            st.palette = FluentPalette::dark();
            st.brushes = FluentBrushes::new(&st.palette);
            enable_win11_custom_titlebar(hwnd, &st.palette);
            set_control_text(st.ed_secret, "my_secret_pw");
            st.test_conn_busy = true;
            st.spinner_deg = 120.0;
            st.banner = Some(InlineBanner {
                kind: BannerKind::Info,
                text: String::from(t("banner.testing_connection")),
                expires_at: Instant::now() + Duration::from_secs(30),
            });
            st.sync_edit_controls();
            unsafe {
                UpdateWindow(hwnd);
            }
            let mut wrc = RECT::default();
            unsafe {
                GetWindowRect(hwnd, &mut wrc);
            }
            if let Some(cv_pw) = FluentCanvas::new(0, wrc.right - wrc.left, wrc.bottom - wrc.top) {
                unsafe {
                    let _ = PrintWindow(hwnd, cv_pw.hdc, 2);
                }
                let _ = cv_pw.save_rounded_window_png(
                    &dir.join("edit_mounted_eye_browse.png"),
                    0.0,
                    Color::rgb(64, 64, 64),
                );
            }
            st.test_conn_busy = false;

            // (b) Offscreen render of Dark 10-Protocol `FluentPopupMenu` with colored protocol badges
            let backends = backend_items();
            let proto_entries: Vec<PopupMenuEntry> = backends
                .iter()
                .enumerate()
                .map(|(i, &lbl)| {
                    PopupMenuEntry::item(100 + i, lbl)
                        .with_protocol_icon(icon_index_for_backend_kind(index_to_backend_kind(i)))
                        .with_checked(i == 0)
                })
                .collect();
            let proto_metrics = compute_popup_menu_metrics(
                &proto_entries,
                PopupMenuConfig {
                    min_width_px: scale_dpi(540, d),
                    align_bottom: false,
                },
                &st.fonts,
                rect(0, 0, 1920, 1080),
                POINT { x: 100, y: 100 },
                d,
            );
            let pw = proto_metrics.win_rc.right - proto_metrics.win_rc.left;
            let ph = proto_metrics.win_rc.bottom - proto_metrics.win_rc.top;
            if let Some(cv_pop) = FluentCanvas::new(0, pw, ph) {
                paint_popup_menu_canvas(
                    &cv_pop,
                    &PopupPaintState {
                        entries: &proto_entries,
                        metrics: &proto_metrics,
                        scroll_y: 0,
                        hovered_idx: Some(3),
                        pressed_idx: None,
                        scrollbar_active: false,
                        palette: &st.palette,
                        fonts: &st.fonts,
                        dpi: d,
                    },
                );
                let _ = cv_pop.save_rounded_window_png(
                    &dir.join("popup_protocols_dark.png"),
                    scale_dpi(8, d) as f32,
                    st.palette.tooltip_border,
                );
            }
        }

        st.enter_dashboard();
        assert!(!st.secret_revealed);
        crate::i18n::set_language_preference(&prev_lang);
        unsafe {
            DestroyWindow(hwnd);
        }
        assert_eq!(settings_window_hwnd(), 0);
    }

    #[test]
    fn live_throughput_upload_progress_and_mdns_service_autofill_work_cleanly() {
        use std::net::Ipv4Addr;

        let _ui_guard = crate::i18n::test_ui_locale_lock();
        let prev_lang = crate::i18n::current_preference();
        crate::i18n::set_language_preference("ko");
        init_modern_visual_styles_and_dpi();

        let verify_dir = std::env::var("VELOMOUNT_VERIFY_UI_DIR").ok();
        let manager = MountManager::new(AppConfig::default());
        let hwnd = create_settings_window_inner(manager, 0, false);
        assert_ne!(hwnd, 0);

        let st_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut SettingsState;
        let st = unsafe { &mut *st_ptr };

        // 1. Live Dashboard throughput & active upload progress formatting
        let p_sftp = DriveProfile {
            id: String::from("rate-sftp"),
            name: String::from("집 시놀로지 NAS"),
            drive_letter: String::from("Z:"),
            backend_kind: ProfileBackendKind::Sftp,
            sftp_host: String::from("192.168.1.10"),
            sftp_user: String::from("admin"),
            remote_root: String::from("/volume1/media"),
            ..DriveProfile::default()
        };
        let p_dav = DriveProfile {
            id: String::from("rate-dav"),
            name: String::from("작업실 Nextcloud"),
            drive_letter: String::from("W:"),
            backend_kind: ProfileBackendKind::WebDav,
            webdav_endpoint: String::from("https://192.168.1.10:5006/dav"),
            remote_root: String::from("/projects"),
            ..DriveProfile::default()
        };
        st.transfer_rates.insert(
            p_sftp.id.clone(),
            RateSample {
                last_at: Instant::now(),
                read_bytes: 100 * 1024 * 1024,
                write_bytes: 0,
                down_bps: 84.2 * 1024.0 * 1024.0,
                up_bps: 0.0,
                pending_uploads: 0,
                active_upload: None,
            },
        );
        st.transfer_rates.insert(
            p_dav.id.clone(),
            RateSample {
                last_at: Instant::now(),
                read_bytes: 0,
                write_bytes: 64 * 1024 * 1024,
                down_bps: 0.0,
                up_bps: 19.1 * 1024.0 * 1024.0,
                pending_uploads: 2,
                active_upload: Some(ActiveUploadProgress {
                    file_name: String::from("render_4k.mp4"),
                    uploaded_bytes: 68 * 1024 * 1024,
                    total_bytes: 100 * 1024 * 1024,
                }),
            },
        );

        let (sftp_line, sftp_col) =
            st.format_mounted_card_status(&p_sftp, "admin@192.168.1.10   ·   /volume1/media");
        assert!(sftp_line.contains("↓ 84.2 MB/s"), "got: {sftp_line}");
        assert_eq!(sftp_col, st.palette.accent_indicator);

        let (dav_line, dav_col) =
            st.format_mounted_card_status(&p_dav, "https://192.168.1.10:5006/dav");
        assert!(
            dav_line.contains("render_4k.mp4")
                && dav_line.contains("68%")
                && dav_line.contains("↑ 19.1 MB/s"),
            "got: {dav_line}"
        );
        assert_eq!(dav_col, st.palette.warning_text);

        // 2. Standard mDNS discovered service auto-fills protocol, host/URL, port, path, and friendly name
        st.enter_edit_profile(DriveProfile::default(), true);
        let svc_davs = DiscoveredLanService {
            protocol: MdnsStorageProtocol::WebDavs,
            instance_name: String::from("DiskStation"),
            hostname: String::from("diskstation.local"),
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 10)),
            port: 5006,
            path: Some(String::from("/dav")),
            explicit_sftp: false,
        };
        st.apply_discovered_lan_service(&svc_davs);
        assert_eq!(st.current_backend(), ProfileBackendKind::WebDav);
        assert_eq!(get_control_text(st.ed_name), "DiskStation (WebDAVS)");
        assert_eq!(
            get_control_text(st.ed_host),
            "https://192.168.0.10:5006/dav"
        );

        if let Some(dir_str) = verify_dir {
            let dir = std::path::PathBuf::from(dir_str);
            let _ = std::fs::create_dir_all(&dir);
            st.palette = FluentPalette::dark();
            st.brushes = FluentBrushes::new(&st.palette);

            // Render Dashboard showing live `↓ 84.2 MB/s` & `업로드 2건 (render_4k.mp4 68%) · ↑ 19.1 MB/s`
            st.view = ViewMode::Dashboard;
            st.banner = None;
            st.rows = vec![
                (
                    p_sftp,
                    MountState::Mounted {
                        drive: String::from("Z:"),
                    },
                ),
                (
                    p_dav,
                    MountState::Mounted {
                        drive: String::from("W:"),
                    },
                ),
            ];
            let d = st.effective_dpi();
            let cv_dash =
                FluentCanvas::new(0, scale_dpi(CLIENT_W, d), scale_dpi(CLIENT_H, d)).unwrap();
            cv_dash.fill_rect(
                rect(0, 0, scale_dpi(CLIENT_W, d), scale_dpi(CLIENT_H, d)),
                st.palette.bg_window,
            );
            st.paint_dashboard(&cv_dash);
            let _ = cv_dash.save_rounded_window_png(
                &dir.join("dash_live_speeds_dark.png"),
                8.0,
                Color::rgb(64, 64, 64),
            );

            // Render EditProfile showing Row 1 `[🌐 주변 서버]` button alongside protocol selector
            st.view = ViewMode::EditProfile { is_new: true };
            let cv_ed =
                FluentCanvas::new(0, scale_dpi(CLIENT_W, d), scale_dpi(CLIENT_H, d)).unwrap();
            cv_ed.fill_rect(
                rect(0, 0, scale_dpi(CLIENT_W, d), scale_dpi(CLIENT_H, d)),
                st.palette.bg_window,
            );
            st.paint_edit_profile(&cv_ed, true);
            let _ = cv_ed.save_rounded_window_png(
                &dir.join("edit_mdns_button_dark.png"),
                8.0,
                Color::rgb(64, 64, 64),
            );
        }

        crate::i18n::set_language_preference(&prev_lang);
        unsafe {
            DestroyWindow(hwnd);
        }
        assert_eq!(settings_window_hwnd(), 0);
    }

    #[test]
    fn inline_volume_bar_geometry_hittest_tooltip_and_offscreen_render() {
        use velomount_core::{BackendSpace, VolumeSpaceEntry};

        let _ui_guard = crate::i18n::test_ui_locale_lock();
        let prev_lang = crate::i18n::current_preference();
        const TIB: u64 = 1024 * 1024 * 1024 * 1024;
        let d = 96u32;
        let widget_rc = rect_dpi(344, 10, 144, 52, d);
        let chart_rc = compute_volume_chart_rect(widget_rc, d);

        // 1. Verify slot geometry for 1, 4, 8, and 12 volumes never overflows `chart_rc`
        for count in [1usize, 4, 8, 12] {
            let (slots, _) = compute_volume_bar_slots(chart_rc, count, d);
            assert_eq!(slots.len(), count.min(MAX_INLINE_VOL_BARS));
            for w in slots.windows(2) {
                assert!(w[0].right < w[1].left, "bars must not overlap for count={count}");
            }
            if let Some(last) = slots.last() {
                assert!(last.right <= chart_rc.right, "bars must fit inside widget for count={count}");
            }
        }

        // 2. Verify individual bar hit-testing on an 8-bay NAS layout
        let (slots8, _) = compute_volume_bar_slots(chart_rc, 8, d);
        for (idx, rc) in slots8.iter().enumerate() {
            let cx = (rc.left + rc.right) / 2;
            let cy = (rc.top + rc.bottom) / 2;
            assert_eq!(
                hit_test_volume_bar_index(widget_rc, 8, cx, cy, d),
                Some(idx),
                "center of bar {idx} must hit-test to Some({idx})"
            );
        }
        // Hovering top header area returns None (shows full multi-volume summary tooltip)
        assert_eq!(
            hit_test_volume_bar_index(widget_rc, 8, widget_rc.left + 20, widget_rc.top + 6, d),
            None
        );

        // 3. Verify multi-line tooltip highlights the exact hovered bar in both Korean and English
        let nas_report = VolumeSpaceReport {
            summary: BackendSpace {
                total_bytes: 30 * TIB,
                free_bytes: 12 * TIB,
            },
            volumes: vec![
                VolumeSpaceEntry {
                    paths: vec![String::from("/Media"), String::from("/Backup")],
                    total_bytes: 16 * TIB,
                    free_bytes: 8 * TIB, // 50% (blue)
                },
                VolumeSpaceEntry {
                    paths: vec![String::from("/Archive")],
                    total_bytes: 12 * TIB,
                    free_bytes: 2 * TIB, // 83% (amber)
                },
                VolumeSpaceEntry {
                    paths: vec![String::from("/Fast")],
                    total_bytes: 2 * TIB,
                    free_bytes: 100 * 1024 * 1024 * 1024, // 95% (coral/red)
                },
            ],
        };
        crate::i18n::set_language_preference("ko");
        let tip_ko = format_volume_space_tooltip(&nas_report, Some(1));
        assert!(tip_ko.contains("▸ /Archive"), "hovered bar 1 must be highlighted: {tip_ko}");
        assert!(tip_ko.contains("• /Media, /Backup"));

        crate::i18n::set_language_preference("en");
        let tip_en = format_volume_space_tooltip(&nas_report, Some(2));
        assert!(tip_en.contains("▸ /Fast"), "hovered bar 2 must be highlighted: {tip_en}");

        // 4. Verify localized header text fits cleanly inside `inner_w` without truncation
        let fonts = FluentFonts::new(d);
        let probe_cv = FluentCanvas::new(0, 520, 120).expect("create probe canvas");
        let inner_w = (widget_rc.right - widget_rc.left) - scale_dpi(12, d);
        for lang_code in ["ko", "en"] {
            crate::i18n::set_language_preference(lang_code);
            let free_lbl = tf("vol.inline_free", &[("free", "12.70 TB")]);
            let cnt_lbl = tf("vol.inline_count", &[("count", "8")]);
            let free_w = probe_cv.measure_text_width(&free_lbl, fonts.caption_bold);
            let cnt_w = probe_cv.measure_text_width(&cnt_lbl, fonts.caption);
            assert!(
                free_w + cnt_w + scale_dpi(8, d) <= inner_w,
                "[{lang_code}] inline header '{free_lbl}' ({free_w}px) + '{cnt_lbl}' ({cnt_w}px) exceeded inner_w {inner_w}px"
            );
        }

        // 5. Verify offscreen GDI+ rendering succeeds cleanly in both dark & light themes for 1-vol and 8-vol
        let single_report = VolumeSpaceReport {
            summary: BackendSpace {
                total_bytes: 16 * TIB,
                free_bytes: 8 * TIB,
            },
            volumes: vec![nas_report.volumes[0].clone()],
        };
        let eight_bay_report = VolumeSpaceReport {
            summary: BackendSpace {
                total_bytes: 64 * TIB,
                free_bytes: 18 * TIB,
            },
            volumes: vec![
                VolumeSpaceEntry { paths: vec![String::from("/Movies")], total_bytes: 12 * TIB, free_bytes: 5 * TIB },
                VolumeSpaceEntry { paths: vec![String::from("/Photo")], total_bytes: 8 * TIB, free_bytes: 3 * TIB },
                VolumeSpaceEntry { paths: vec![String::from("/Backup")], total_bytes: 10 * TIB, free_bytes: 1500 * 1024 * 1024 * 1024 },
                VolumeSpaceEntry { paths: vec![String::from("/Work")], total_bytes: 4 * TIB, free_bytes: 200 * 1024 * 1024 * 1024 },
                VolumeSpaceEntry { paths: vec![String::from("/Music")], total_bytes: 6 * TIB, free_bytes: 4 * TIB },
                VolumeSpaceEntry { paths: vec![String::from("/Archive")], total_bytes: 12 * TIB, free_bytes: 2 * TIB },
                VolumeSpaceEntry { paths: vec![String::from("/Docker")], total_bytes: 4 * TIB, free_bytes: 2500 * 1024 * 1024 * 1024 },
                VolumeSpaceEntry { paths: vec![String::from("/Download")], total_bytes: 8 * TIB, free_bytes: TIB },
            ],
        };
        for p in [FluentPalette::dark(), FluentPalette::light()] {
            let cv = FluentCanvas::new(0, 520, 120).expect("create offscreen canvas");
            cv.fill_rect(rect(0, 0, 520, 120), p.bg_card);
            draw_inline_volume_widget(&cv, widget_rc, &single_report, Some(0), true, &fonts, &p, d);
            draw_inline_volume_widget(&cv, widget_rc, &eight_bay_report, Some(3), true, &fonts, &p, d);
        }

        // Optional visual preview dump for pixel inspection (`VELOMOUNT_UI_VERIFY_DIR`)
        if let Ok(dir_str) = std::env::var("VELOMOUNT_UI_VERIFY_DIR") {
            let dir = std::path::PathBuf::from(dir_str);
            let _ = std::fs::create_dir_all(&dir);
            crate::i18n::set_language_preference("ko");
            let samples: [(&str, &VolumeSpaceReport, Option<usize>, bool); 3] = [
                ("8-Bay Synology DS1815+ (hover bar 4)", &eight_bay_report, Some(3), true),
                ("3-Volume NAS (idle)", &nas_report, None, false),
                ("1-Volume SFTP / Cloud (idle)", &single_report, None, false),
            ];
            for (tag, p) in [("dark", FluentPalette::dark()), ("light", FluentPalette::light())] {
                let cv = FluentCanvas::new(0, 780, 290).expect("create preview canvas");
                cv.fill_rect(rect(0, 0, 780, 290), p.bg_window);
                for (row_i, (label, rep, hov_bar, hov_w)) in samples.iter().enumerate() {
                    let ly = 20 + (row_i as i32) * 86;
                    let card_rc = rect(22, ly, 736, 72);
                    cv.draw_card(card_rc, 8.0, p.bg_card, p.border_card);
                    cv.draw_protocol_tile(
                        rect(card_rc.left + 14, card_rc.top + 14, 44, 44),
                        crate::drive_icon::ICON_IDX_SFTP,
                        p.is_dark,
                    );
                    cv.draw_pill_badge(rect(card_rc.left + 70, card_rc.top + 13, 42, 20), "Z:", p.success_soft_bg, p.success_text, fonts.caption_bold);
                    cv.draw_text(rect(card_rc.left + 120, card_rc.top + 11, 192, 24), label, fonts.section, p.text_primary, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                    cv.draw_text(rect(card_rc.left + 70, card_rc.top + 39, 242, 20), "● 연결됨  ·  nana41na@192.168.219.102  ·  /", fonts.caption, p.text_secondary, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
                    let wrc = rect(344, ly + 10, 144, 52);
                    draw_inline_volume_widget(&cv, wrc, rep, *hov_bar, *hov_w, &fonts, &p, d);
                    cv.draw_icon_text_button(rect(500, ly + 19, 112, 34), ICON_STOP, t("dash.btn_disconnect"), ButtonStyle::DangerOutline, false, false, true, &fonts, true, &p, d);
                    cv.draw_icon_only_button(rect(620, ly + 19, 36, 34), ICON_FOLDER_OPEN, "O", ButtonStyle::Secondary, false, false, true, &fonts, &p, d);
                    cv.draw_icon_only_button(rect(662, ly + 19, 36, 34), ICON_SETTINGS, "E", ButtonStyle::Secondary, false, false, true, &fonts, &p, d);
                    cv.draw_icon_only_button(rect(704, ly + 19, 36, 34), ICON_DELETE, "X", ButtonStyle::Secondary, false, false, true, &fonts, &p, d);
                }
                let _ = cv.save_rounded_window_png(
                    &dir.join(format!("inline_vol_preview_{tag}.png")),
                    8.0,
                    Color::rgb(64, 64, 64),
                );
            }
        }

        crate::i18n::set_language_preference(&prev_lang);
    }

    #[test]
    fn settings_window_remembers_resized_height_across_close_reopen_and_clamps_to_work_area() {
        let _ui_guard = crate::i18n::test_ui_locale_lock();
        let prev_lang = crate::i18n::current_preference();
        crate::i18n::set_language_preference("ko");
        init_modern_visual_styles_and_dpi();

        // 1. DPI round-trip must have zero 1px drift across standard Windows scale factors
        for dpi in [96u32, 120, 144, 168, 192, 240] {
            for h in [CLIENT_H, 687, 720, 815, 1024, 1400] {
                assert_eq!(
                    unscale_dpi(scale_dpi(h, dpi), dpi),
                    h,
                    "scale_dpi/unscale_dpi drifted at dpi={dpi}, h={h}"
                );
            }
        }

        // 2. Pure work-area geometry: restore saved height, center vertically, and clamp on small displays
        let fhd_work = RECT {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1040,
        };
        let (_, _, w_def, h_def) = compute_initial_settings_window_rect(96, None, fhd_work);
        let (exp_w, exp_min_h) = outer_size_for_client(96, CLIENT_W, CLIENT_H);
        assert_eq!((w_def, h_def), (exp_w, exp_min_h));

        let (x_tall, y_tall, w_tall, h_tall) =
            compute_initial_settings_window_rect(96, Some(720), fhd_work);
        let (_, exp_tall_h) = outer_size_for_client(96, CLIENT_W, 720);
        assert_eq!((w_tall, h_tall), (exp_w, exp_tall_h));
        assert_eq!(x_tall, (1920 - exp_w) / 2);
        assert_eq!(y_tall, (1040 - exp_tall_h) / 2);

        let laptop_work = RECT {
            left: 0,
            top: 0,
            right: 1366,
            bottom: 728,
        };
        let (_, y_clamped, _, h_clamped) =
            compute_initial_settings_window_rect(96, Some(1600), laptop_work);
        assert_eq!(
            h_clamped, 728,
            "oversized remembered height must clamp to monitor work area height"
        );
        assert_eq!(y_clamped, 0, "clamped window must stay flush at top of work area");

        // 3. Live Win32 HWND + isolated temp profiles.json E2E lifecycle
        let tmp_dir = std::env::temp_dir().join(format!(
            "velomount_win_h_e2e_{}",
            velomount_core::winfsp_dl::now_filetime()
        ));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let cfg_path = tmp_dir.join("profiles.json");

        // 3a. Open & close without resizing -> must NOT touch disk (0 writes)
        let mgr1 = MountManager::new_with_config_path(AppConfig::default(), Some(cfg_path.clone()));
        let hwnd1 = create_settings_window_inner(mgr1.clone(), 0, false);
        assert_ne!(hwnd1, 0);
        let d = unsafe {
            let dp = GetDpiForWindow(hwnd1);
            if dp == 0 { GetDpiForSystem().max(96) } else { dp }
        };
        let mut crc = RECT::default();
        unsafe {
            GetClientRect(hwnd1, &mut crc);
        }
        assert_eq!(crc.bottom, scale_dpi(CLIENT_H, d));
        unsafe {
            DestroyWindow(hwnd1);
        }
        assert!(
            !cfg_path.exists(),
            "closing without resizing must not perform redundant profiles.json writes"
        );

        // 3b. Open, resize taller (+80 logical px, fitting 7 drive cards), commit via WM_EXITSIZEMOVE,
        //     then minimize before closing to verify minimized state never corrupts saved height.
        let target_logical_h = CLIENT_H + 80;
        let hwnd2 = create_settings_window_inner(mgr1.clone(), 0, false);
        assert_ne!(hwnd2, 0);
        let (fixed_w, target_outer_h) = outer_size_for_client(d, CLIENT_W, target_logical_h);
        unsafe {
            SetWindowPos(
                hwnd2,
                0,
                0,
                0,
                fixed_w,
                target_outer_h,
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
            SendMessageW(hwnd2, WM_EXITSIZEMOVE, 0, 0);
        }
        let persisted_after_drag = AppConfig::load_from(&cfg_path).unwrap();
        assert_eq!(
            persisted_after_drag.settings_window_height_logical,
            Some(target_logical_h)
        );
        unsafe {
            ShowWindow(hwnd2, SW_MINIMIZE);
            DestroyWindow(hwnd2);
        }
        let persisted_after_min_close = AppConfig::load_from(&cfg_path).unwrap();
        assert_eq!(
            persisted_after_min_close.settings_window_height_logical,
            Some(target_logical_h),
            "minimizing before close must preserve remembered normal height"
        );

        // 3c. Reopen with a brand-new MountManager loaded from disk (simulating app restart):
        //     window must restore the remembered height (clamped only if host work area is smaller).
        let reloaded_cfg = AppConfig::load_from(&cfg_path).unwrap();
        let mgr2 = MountManager::new_with_config_path(reloaded_cfg, Some(cfg_path.clone()));
        let hwnd3 = create_settings_window_inner(mgr2.clone(), 0, false);
        assert_ne!(hwnd3, 0);
        let mut crc3 = RECT::default();
        unsafe {
            GetClientRect(hwnd3, &mut crc3);
        }
        let work_rc = primary_monitor_work_area();
        let (_, _, _, exp_reopen_outer_h) =
            compute_initial_settings_window_rect(d, Some(target_logical_h), work_rc);
        let (_, min_outer_h) = outer_size_for_client(d, CLIENT_W, CLIENT_H);
        let frame_bottom_px = min_outer_h - scale_dpi(CLIENT_H, d);
        let exp_reopen_client_h = exp_reopen_outer_h - frame_bottom_px;
        assert_eq!(
            crc3.bottom, exp_reopen_client_h,
            "reopened window must restore remembered client height"
        );

        // 3d. Shrink back to default height without WM_EXITSIZEMOVE and destroy:
        //     WM_NCDESTROY fallback must clear the override back to None.
        let (_, def_outer_h) = outer_size_for_client(d, CLIENT_W, CLIENT_H);
        unsafe {
            SetWindowPos(
                hwnd3,
                0,
                0,
                0,
                fixed_w,
                def_outer_h,
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
            DestroyWindow(hwnd3);
        }
        let after_reset = AppConfig::load_from(&cfg_path).unwrap();
        assert_eq!(
            after_reset.settings_window_height_logical, None,
            "shrinking back to default height must clear persisted override on close"
        );

        crate::i18n::set_language_preference(&prev_lang);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn mount_mode_selector_and_locale_font_switching_work_cleanly() {
        let _ui_guard = crate::i18n::test_ui_locale_lock();
        let prev_lang = crate::i18n::current_preference();
        init_modern_visual_styles_and_dpi();

        let manager = MountManager::new(AppConfig::default());
        let hwnd = create_settings_window_inner(manager.clone(), 0, false);
        assert_ne!(hwnd, 0);
        let st_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut SettingsState;
        let st = unsafe { &mut *st_ptr };

        // 1. Live locale switch rebuilds FluentFonts to the locale-appropriate native typeface
        crate::i18n::set_language_preference("en");
        st.refresh_fonts_if_locale_changed();
        assert_eq!(st.fonts.locale, "en");
        assert_eq!(crate::fluent_ui::resolve_ui_font_family("en"), "Segoe UI");

        crate::i18n::set_language_preference("ko");
        st.refresh_fonts_if_locale_changed();
        assert_eq!(st.fonts.locale, "ko");
        assert_eq!(crate::fluent_ui::resolve_ui_font_family("ko"), "Malgun Gothic");

        crate::i18n::set_language_preference("zh-CN");
        st.refresh_fonts_if_locale_changed();
        assert_eq!(st.fonts.locale, "zh-CN");
        let zh_face = crate::fluent_ui::resolve_ui_font_family("zh-CN");
        assert!(
            matches!(zh_face, "Microsoft YaHei UI" | "Microsoft YaHei" | "SimSun"),
            "zh-CN must resolve to a native Simplified Chinese UI font, got {zh_face}"
        );

        crate::i18n::set_language_preference("zh-TW");
        st.refresh_fonts_if_locale_changed();
        assert_eq!(st.fonts.locale, "zh-TW");
        let zh_tw_face = crate::fluent_ui::resolve_ui_font_family("zh-TW");
        assert!(
            matches!(
                zh_tw_face,
                "Microsoft JhengHei UI" | "Microsoft JhengHei" | "PMingLiU"
            ),
            "zh-TW must resolve to a native Traditional Chinese UI font, got {zh_tw_face}"
        );

        crate::i18n::set_language_preference("ja");
        st.refresh_fonts_if_locale_changed();
        assert_eq!(st.fonts.locale, "ja");
        let ja_face = crate::fluent_ui::resolve_ui_font_family("ja");
        assert!(
            matches!(
                ja_face,
                "Yu Gothic UI" | "Meiryo UI" | "Meiryo" | "MS UI Gothic"
            ),
            "ja must resolve to a native Japanese UI font, got {ja_face}"
        );

        // 2. Mount mode defaults to Network, marks dirty on change, saves & reloads LocalDisk
        let prof = DriveProfile {
            id: String::from("mm-ui-test"),
            name: String::from("CSTCloud WebDAV"),
            backend_kind: ProfileBackendKind::WebDav,
            webdav_endpoint: String::from("https://data.cstcloud.cn/dav"),
            ..DriveProfile::default()
        };
        st.enter_edit_profile(prof, false);
        assert_eq!(st.sel_mount_mode_idx, 0);
        assert!(!st.is_edit_form_dirty());

        let plan = st.compute_edit_layout(false);
        let mm_dd = plan
            .dropdowns
            .iter()
            .find(|dd| dd.spot == HotSpot::DropMountMode)
            .expect("EditProfile must expose DropMountMode dropdown");
        let tip = st.resolve_tooltip(mm_dd.box_rc.left + 4, mm_dd.box_rc.top + 4);
        assert!(
            tip.as_ref().is_some_and(|(k, _, text)| {
                *k == TooltipKey::Hot(HotSpot::DropMountMode) && !text.trim().is_empty()
            }),
            "hovering DropMountMode must display a descriptive tooltip"
        );

        st.sel_mount_mode_idx = 1; // Switch to LocalDisk
        assert!(st.is_edit_form_dirty(), "changing mount mode must mark form dirty");
        let saved_id = st.collect_and_save(hwnd).expect("collect_and_save must succeed");
        assert_eq!(saved_id, "mm-ui-test");
        assert!(!st.is_edit_form_dirty());

        let snap = manager.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].0.mount_mode, DriveMountMode::LocalDisk);

        // Re-opening the saved profile populates sel_mount_mode_idx == 1
        st.enter_edit_profile(snap[0].0.clone(), false);
        assert_eq!(st.sel_mount_mode_idx, 1);

        unsafe {
            DestroyWindow(hwnd);
        }
        assert_eq!(settings_window_hwnd(), 0);
        crate::i18n::set_language_preference(&prev_lang);
    }
}
