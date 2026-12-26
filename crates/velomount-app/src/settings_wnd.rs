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
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use velomount_core::{
    parse_google_client_secret_json, run_pkce_browser_login, OAuthPkceRequest, OAuthProvider,
    OAuthTokenResult,
};

use crate::about_wnd::{
    show_about_window, velomount_file_lock_guide_url, VELOMOUNT_FEEDBACK_URL,
};
use crate::config::{
    default_known_hosts_path, DriveProfile, FtpSecurityKind, HostKeyMode, ProfileBackendKind,
    SftpAuthKind, TlsTrustKind,
};
use crate::fluent_ui::{
    apply_win11_window_theme, backend_visual_spec, enable_win11_custom_titlebar, pt_in_rect, rect,
    rect_dpi, ButtonStyle, FluentBrushes, FluentCanvas, FluentFonts, FluentPalette, ICON_ADD,
    ICON_BACK, ICON_CLOUD, ICON_COPY, ICON_DELETE, ICON_FEEDBACK, ICON_FOLDER_OPEN, ICON_INFO,
    ICON_PLAY, ICON_SETTINGS, ICON_STOP, ICON_SYNC,
};
use crate::i18n::{current_preference, current_selector_label, language_menu_options, t, tf};
use crate::manager::{
    clean_user_path, file_looks_like_private_key, test_profile_connection, ConnectionTestReport,
    MountManager, MountState,
};
use crate::win32_ui::{
    available_drive_letters, catch_wndproc, get_control_text, is_windows_startup_enabled,
    is_winfsp_missing, pick_folder, pick_open_file, pick_open_json_file, pick_save_json_file,
    prompt_winfsp_install_guide, scale_dpi, set_control_text, set_edit_cue_banner,
    set_windows_startup_enabled, shell_open, to_wide, trim_working_set, AdjustWindowRectEx,
    AppendMenuW, BeginPaint, ClientToScreen, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyMenu, DestroyWindow, DispatchMessageW, EnableWindow, EndPaint, GetClientRect,
    GetDpiForSystem, GetDpiForWindow, GetFocus, GetMessageW, GetModuleHandleW, GetSystemMetrics,
    GetWindowLongPtrW, IntersectClipRect, InvalidateRect, IsWindow, IsZoomed, KillTimer,
    LoadCursorW, MessageBoxW, PostMessageW, RegisterClassExW, RestoreDC, SaveDC, ScreenToClient,
    SendMessageW, SetBkColor, SetCursor, SetFocus, SetForegroundWindow, SetTextColor, SetTimer,
    SetWindowLongPtrW, SetWindowPos, ShowWindow, TrackMouseEvent, TrackPopupMenu, TranslateMessage,
    UpdateWindow, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_RIGHT, DT_SINGLELINE, DT_VCENTER,
    DT_WORDBREAK, EN_KILLFOCUS, EN_SETFOCUS, ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE,
    ES_PASSWORD, ES_WANTRETURN, GWLP_USERDATA, HTCAPTION, HTCLIENT, HTSYSMENU, IDC_ARROW, IDC_HAND,
    IDYES, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MB_YESNO, MF_CHECKED, MF_SEPARATOR,
    MF_STRING, MSG, NCCALCSIZE_PARAMS, PAINTSTRUCT, POINT, RECT, SWP_FRAMECHANGED, SWP_NOACTIVATE,
    SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SW_HIDE, SW_MINIMIZE, SW_RESTORE, SW_SHOW, TME_LEAVE,
    TPM_LEFTALIGN, TPM_RETURNCMD, TPM_TOPALIGN, TRACKMOUSEEVENT, WM_ACTIVATE, WM_APP_OAUTH_DONE,
    WM_APP_TEST_CONN_DONE, WM_CLOSE, WM_COMMAND, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC,
    WM_ERASEBKGND, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSELEAVE, WM_MOUSEMOVE,
    WM_MOUSEWHEEL, WM_NCACTIVATE, WM_NCCALCSIZE, WM_NCDESTROY, WM_NCHITTEST, WM_NCMOUSEMOVE,
    WM_PAINT, WM_SETCURSOR, WM_SETFONT, WM_SETTINGCHANGE, WM_TIMER, WNDCLASSEXW, WS_CAPTION,
    WS_CHILD, WS_CLIPCHILDREN, WS_EX_APPWINDOW, WS_EX_CONTROLPARENT, WS_EX_DLGMODALFRAME,
    WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
};

const SETTINGS_CLASS_NAME: &str = "VeloMountSettingsWnd";
const TIMER_STATUS_REFRESH: usize = 1;
const EM_SETREADONLY: u32 = 0x00CF;
const CS_DBLCLKS: u32 = 0x0008;

const CLIENT_W: i32 = 780;
const CLIENT_H: i32 = 608;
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

fn backend_items() -> [&'static str; 10] {
    [
        t("backend.desc.sftp"),
        t("backend.desc.ftp"),
        t("backend.desc.webdav"),
        t("backend.desc.smb"),
        t("backend.desc.nfs"),
        t("backend.desc.http_dir"),
        t("backend.desc.s3"),
        t("backend.desc.onedrive"),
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
        ProfileBackendKind::GoogleDrive => 8,
        ProfileBackendKind::LocalFolder => 9,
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
        8 => ProfileBackendKind::GoogleDrive,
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
    DashRowBody(usize),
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
    DropDrive,
    DropAuth,
    DropHostKey,
    BtnBrowseKey,
    BtnBrowseKh,
    BtnBrowseRoot,
    BtnOAuthImportJson,
    BtnOAuthConsole,
    BtnOAuthLogin,
    ToggleAutoMount,
    ToggleReadOnly,
    ToggleFileLock,
    BtnFileLockHelp,
    AccordionAdvanced,
    ToggleBackendOpt,
    BtnBackendOptHelp,
    EditSaveAndConnect,
    EditSaveOnly,
    EditCancel,
    InputBox(isize),
}

struct DashRowLayout {
    idx: usize,
    card_rc: RECT,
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
    adv_inline_tags: Vec<(&'static str, RECT)>,

    footer_buttons: Vec<ActionBtnSpec>,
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
    rc_bottom_bar: RECT,
    rc_toggle_startup: RECT,
    rc_toggle_notifs: RECT,
    rc_winfsp_btn: Option<RECT>,
    rc_lang_dropdown: RECT,
}

struct SettingsState {
    hwnd_self: isize,
    dpi: u32,
    window_active: bool,
    palette: FluentPalette,
    fonts: FluentFonts,
    brushes: FluentBrushes,

    manager: Arc<MountManager>,
    app_icon: isize,

    view: ViewMode,
    rows: Vec<(DriveProfile, MountState)>,
    dash_scroll: i32,

    editing_profile: DriveProfile,
    drive_choices: Vec<String>,
    sel_backend_idx: usize,
    sel_drive_idx: usize,
    sel_auth_idx: usize,
    sel_hostkey_idx: usize,

    val_win_startup: bool,
    val_notifications: bool,
    val_automount: bool,
    val_readonly: bool,
    val_file_lock: bool,
    val_backend_opt: bool,
    advanced_open: bool,

    hovered: Option<HotSpot>,
    pressed: Option<HotSpot>,
    tracking_mouse: bool,
    banner: Option<InlineBanner>,

    oauth_cancel: Option<Arc<AtomicBool>>,
    #[allow(clippy::type_complexity)]
    oauth_result: Arc<Mutex<Option<(String, OAuthProvider, Result<OAuthTokenResult, String>)>>>,

    test_conn_busy: bool,
    test_conn_result: Arc<Mutex<Option<Result<ConnectionTestReport, String>>>>,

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
        st.val_notifications = st.manager.notifications_enabled();
        st.sync_edit_controls();
    }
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

    let win_style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    let ex_style = WS_EX_APPWINDOW | WS_EX_CONTROLPARENT;
    let mut frame = rect(0, 0, scale_dpi(CLIENT_W, dpi), scale_dpi(CLIENT_H, dpi));
    unsafe {
        AdjustWindowRectEx(&mut frame, win_style, 0, ex_style);
    }
    let win_w = frame.right - frame.left;
    // `WM_NCCALCSIZE` removes the standard top non-client caption (`rgrc[0].top = orig_top`),
    // so only the bottom frame thickness (`frame.bottom - client_h`) adds to outer height.
    let win_h = frame.bottom;
    let screen_w = unsafe { GetSystemMetrics(0) };
    let screen_h = unsafe { GetSystemMetrics(1) };
    let win_x = ((screen_w - win_w) / 2).max(24);
    let win_y = ((screen_h - win_h) / 2).max(24);

    let title_w = to_wide("VeloMount");
    let hwnd = unsafe {
        CreateWindowExW(
            ex_style,
            cls_w.as_ptr(),
            title_w.as_ptr(),
            win_style,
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

    let rows = manager.snapshot();
    let mut state = Box::new(SettingsState {
        hwnd_self: hwnd,
        dpi,
        window_active: true,
        palette,
        fonts,
        brushes,
        manager,
        app_icon,
        view: ViewMode::Dashboard,
        rows,
        dash_scroll: 0,
        editing_profile: DriveProfile::default(),
        drive_choices: Vec::new(),
        sel_backend_idx: 0,
        sel_drive_idx: 0,
        sel_auth_idx: 0,
        sel_hostkey_idx: 0,
        val_win_startup: is_windows_startup_enabled(),
        val_notifications: true,
        val_automount: false,
        val_readonly: false,
        val_file_lock: false,
        val_backend_opt: false,
        advanced_open: false,
        hovered: None,
        pressed: None,
        tracking_mouse: false,
        banner: None,
        oauth_cancel: None,
        oauth_result: Arc::new(Mutex::new(None)),
        test_conn_busy: false,
        test_conn_result: Arc::new(Mutex::new(None)),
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
    state.val_notifications = state.manager.notifications_enabled();
    state.sync_edit_controls();

    let raw_ptr = Box::into_raw(state);
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_ptr as isize);
        SetTimer(hwnd, TIMER_STATUS_REFRESH, 2000, core::ptr::null());
        SETTINGS_HWND.store(hwnd, Ordering::Release);
        if show_now {
            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);
            SetForegroundWindow(hwnd);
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

    fn current_backend(&self) -> ProfileBackendKind {
        index_to_backend_kind(self.sel_backend_idx)
    }

    fn set_banner(&mut self, kind: BannerKind, text: impl Into<String>, secs: u64) {
        self.banner = Some(InlineBanner {
            kind,
            text: text.into(),
            expires_at: Instant::now() + Duration::from_secs(secs),
        });
        self.sync_edit_controls();
    }

    fn enter_dashboard(&mut self) {
        self.view = ViewMode::Dashboard;
        self.hovered = None;
        self.pressed = None;
        self.rows = self.manager.snapshot();
        self.sync_edit_controls();
    }

    fn enter_edit_profile(&mut self, prof: DriveProfile, is_new: bool) {
        self.view = ViewMode::EditProfile { is_new };
        self.hovered = None;
        self.pressed = None;
        self.banner = None;
        self.advanced_open = false;
        self.load_profile_into_form(prof);
        unsafe {
            SetFocus(self.ed_name);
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
        set_control_text(self.ed_name, &prof.name);
        set_control_text(self.ed_label, &prof.volume_label);
        self.sel_backend_idx = backend_kind_to_index(prof.backend_kind);

        self.drive_choices = available_drive_letters(Some(&prof.drive_letter));
        self.sel_drive_idx = self
            .drive_choices
            .iter()
            .position(|d| d.eq_ignore_ascii_case(&prof.drive_letter))
            .unwrap_or(0);

        self.val_automount = prof.auto_mount;
        self.val_readonly = prof.read_only;
        self.val_file_lock = prof.file_lock_enabled;

        set_control_text(self.ed_chunk_mib, &prof.chunk_size_mib.to_string());
        set_control_text(self.ed_cache_mib, &prof.max_cache_mib.to_string());
        set_control_text(self.ed_concurrency, &prof.max_concurrent_reads.to_string());

        self.editing_profile = prof;
        self.populate_backend_fields();
        self.sync_edit_controls();
    }

    fn update_cue_banners(&self) {
        let kind = self.current_backend();
        let has_sec = self.editing_profile.has_saved_secret();
        set_edit_cue_banner(self.ed_name, t("hint.drive_name"));
        set_edit_cue_banner(self.ed_label, "VeloDrive");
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
            ProfileBackendKind::OneDrive => {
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
            ProfileBackendKind::OneDrive => {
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

        let rc_list_clip = rect_dpi(18, list_top_l, 744, 540 - list_top_l, d);
        let rc_empty_add = if self.rows.is_empty() {
            Some(rect_dpi(288, 294, 204, 36, d))
        } else {
            None
        };

        let mut rows = Vec::with_capacity(self.rows.len());
        for idx in 0..self.rows.len() {
            let ly = list_top_l + 2 + (idx as i32) * 80 - self.dash_scroll;
            rows.push(DashRowLayout {
                idx,
                card_rc: rect_dpi(22, ly, 736, 72, d),
                btn_mount: rect_dpi(500, ly + 19, 112, 34, d),
                btn_explore: rect_dpi(620, ly + 19, 36, 34, d),
                btn_edit: rect_dpi(662, ly + 19, 36, 34, d),
                btn_delete: rect_dpi(704, ly + 19, 36, 34, d),
            });
        }

        let rc_bottom_bar = rect_dpi(22, 548, 736, 46, d);
        let rc_toggle_startup = rect_dpi(212, 561, 40, 20, d);
        let rc_toggle_notifs = rect_dpi(438, 561, 40, 20, d);
        let rc_winfsp_btn = if is_winfsp_missing() {
            Some(rect_dpi(504, 557, 116, 28, d))
        } else {
            None
        };
        let rc_lang_dropdown = rect_dpi(628, 557, 118, 28, d);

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
            rc_bottom_bar,
            rc_toggle_startup,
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
            if is_new { 526 } else { 422 },
            7,
            144,
            28,
            d,
        );
        let rc_duplicate = if is_new {
            None
        } else {
            Some(rect_dpi(572, 7, 98, 28, d))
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

        // Row 1: Service Type
        let backends = backend_items();
        let cy = add_row(t("edit.row.service"), true, &mut cur_y);
        dropdowns.push(DropdownSpec {
            spot: HotSpot::DropBackend,
            value_text: String::from(backends[self.sel_backend_idx.min(backends.len() - 1)]),
            box_rc: rect_dpi(200, cy, 540, 28, d),
        });

        // Row 2: Drive Letter & Profile Name
        let cy = add_row(t("edit.row.drive_name"), false, &mut cur_y);
        let cur_drv = self
            .drive_choices
            .get(self.sel_drive_idx)
            .map(|s| {
                if s == "*" {
                    String::from(t("common.auto_assign"))
                } else {
                    tf("common.network_drive", &[("drive", s.as_str())])
                }
            })
            .unwrap_or_else(|| String::from(t("common.auto_assign")));
        dropdowns.push(DropdownSpec {
            spot: HotSpot::DropDrive,
            value_text: cur_drv,
            box_rc: rect_dpi(200, cy, 148, 28, d),
        });
        set_edit(self.ed_name, 356, cy, 384, 28, false);

        // Backend-specific rows (all strictly x = 200..740!)
        match kind {
            ProfileBackendKind::Sftp => {
                let cy = add_row(t("edit.row.host_port"), false, &mut cur_y);
                set_edit(self.ed_host, 200, cy, 444, 28, false);
                set_edit(self.ed_port, 654, cy, 86, 28, false);

                let cy = add_row(t("edit.row.remote_root"), false, &mut cur_y);
                set_edit(self.ed_path_or_root, 200, cy, 540, 28, false);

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
                set_edit(self.ed_path_or_root, 200, cy, 540, 28, false);

                let cy = add_row(t("edit.row.user_password"), false, &mut cur_y);
                set_edit(self.ed_user, 200, cy, 264, 28, false);
                set_edit(self.ed_secret, 474, cy, 266, 28, false);
            }
            ProfileBackendKind::WebDav => {
                let cy = add_row(t("edit.row.webdav_url"), false, &mut cur_y);
                set_edit(self.ed_host, 200, cy, 540, 28, false);

                let cy = add_row(t("edit.row.remote_root"), false, &mut cur_y);
                set_edit(self.ed_path_or_root, 200, cy, 540, 28, false);

                let cy = add_row(t("edit.row.user_password"), false, &mut cur_y);
                set_edit(self.ed_user, 200, cy, 264, 28, false);
                set_edit(self.ed_secret, 474, cy, 266, 28, false);
            }
            ProfileBackendKind::Smb => {
                let cy = add_row(t("edit.row.host_port"), false, &mut cur_y);
                set_edit(self.ed_host, 200, cy, 444, 28, false);
                set_edit(self.ed_port, 654, cy, 86, 28, false);

                let cy = add_row(t("edit.row.smb_share_path"), false, &mut cur_y);
                set_edit(self.ed_keypath, 200, cy, 264, 28, false);
                set_edit(self.ed_path_or_root, 474, cy, 266, 28, false);

                let cy = add_row(t("edit.row.user_password"), false, &mut cur_y);
                set_edit(self.ed_user, 200, cy, 264, 28, false);
                set_edit(self.ed_secret, 474, cy, 266, 28, false);
            }
            ProfileBackendKind::Nfs => {
                let cy = add_row(t("edit.row.nfs_host_port"), false, &mut cur_y);
                set_edit(self.ed_host, 200, cy, 444, 28, false);
                set_edit(self.ed_port, 654, cy, 86, 28, false);

                let cy = add_row(t("edit.row.nfs_export"), false, &mut cur_y);
                set_edit(self.ed_path_or_root, 200, cy, 540, 28, false);

                let cy = add_row(t("edit.row.nfs_uid_gid"), false, &mut cur_y);
                set_edit(self.ed_user, 200, cy, 264, 28, false);
                set_edit(self.ed_keypath, 474, cy, 266, 28, false);
            }
            ProfileBackendKind::HttpDir => {
                let cy = add_row(t("edit.row.http_url"), false, &mut cur_y);
                set_edit(self.ed_host, 200, cy, 540, 28, false);

                let cy = add_row(t("edit.row.http_subpath"), false, &mut cur_y);
                set_edit(self.ed_path_or_root, 200, cy, 540, 28, false);

                let cy = add_row(t("edit.row.http_auth"), false, &mut cur_y);
                set_edit(self.ed_user, 200, cy, 264, 28, false);
                set_edit(self.ed_secret, 474, cy, 266, 28, false);
            }
            ProfileBackendKind::S3 => {
                let cy = add_row(t("edit.row.s3_endpoint_region"), false, &mut cur_y);
                set_edit(self.ed_host, 200, cy, 412, 28, false);
                set_edit(self.ed_port, 622, cy, 118, 28, false);

                let cy = add_row(t("edit.row.s3_bucket_path"), false, &mut cur_y);
                set_edit(self.ed_user, 200, cy, 264, 28, false);
                set_edit(self.ed_path_or_root, 474, cy, 266, 28, false);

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
                set_edit(self.ed_path_or_root, 200, cy, 540, 28, false);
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
                set_edit(self.ed_path_or_root, 200, cy, 540, 28, false);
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

        // Card 2: Mount Options (Auto-mount | Read-only protection | Shared file lock)
        cur_y += 8;
        let rc_opts_card = rect_dpi(22, cur_y, 736, 42, d);
        let rc_toggle_automount = rect_dpi(214, cur_y + 11, 40, 20, d);
        let rc_toggle_readonly = rect_dpi(458, cur_y + 11, 40, 20, d);
        let rc_help_filelock = rect_dpi(672, cur_y + 9, 24, 24, d);
        let rc_toggle_filelock = rect_dpi(702, cur_y + 11, 40, 20, d);
        cur_y += 50;

        // Card 3: Collapsible Advanced Expander
        let adv_top = cur_y;
        let rc_adv_header = rect_dpi(22, adv_top, 736, 38, d);
        let mut adv_opt_switch = None;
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
                        let dd_w = if is_pin { 256 } else { 540 };
                        dropdowns.push(DropdownSpec {
                            spot: HotSpot::DropHostKey,
                            value_text: String::from(tls_list[self.sel_hostkey_idx.min(2)]),
                            box_rc: rect_dpi(200, cy, dd_w, 28, d),
                        });
                        if is_pin {
                            set_edit(self.ed_hostkey_val, 464, cy, 276, 28, false);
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
                ProfileBackendKind::GoogleDrive | ProfileBackendKind::OneDrive => {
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

            // Volume Label & Backend Optimization Toggle Row
            let cy = add_row(t("edit.adv.row.vol_and_opt"), false, &mut cur_y);
            set_edit(self.ed_label, 200, cy, 152, 28, false);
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
                | ProfileBackendKind::OneDrive => None,
            };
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
        }

        let rc_adv_card = rect_dpi(22, adv_top, 736, cur_y - adv_top, d);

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
                rc: rect_dpi(424, 567, 152, 32, d),
                enabled: !is_busy_mount,
                bold: true,
            });
            footer_buttons.push(ActionBtnSpec {
                spot: HotSpot::EditSaveOnly,
                icon: "",
                label: String::from(t("common.save")),
                style: ButtonStyle::Secondary,
                rc: rect_dpi(584, 567, 84, 32, d),
                enabled: true,
                bold: true,
            });
            footer_buttons.push(ActionBtnSpec {
                spot: HotSpot::EditCancel,
                icon: "",
                label: String::from(t("common.cancel")),
                style: ButtonStyle::Secondary,
                rc: rect_dpi(676, 567, 82, 32, d),
                enabled: true,
                bold: false,
            });
        } else {
            footer_buttons.push(ActionBtnSpec {
                spot: HotSpot::EditSaveOnly,
                icon: "",
                label: String::from(t("common.save_changes")),
                style: ButtonStyle::Accent,
                rc: rect_dpi(538, 567, 130, 32, d),
                enabled: true,
                bold: true,
            });
            footer_buttons.push(ActionBtnSpec {
                spot: HotSpot::EditCancel,
                icon: "",
                label: String::from(t("common.back")),
                style: ButtonStyle::Secondary,
                rc: rect_dpi(676, 567, 82, 32, d),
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
                            let ix = ep.box_rc.left + pad_x;
                            let iy = ep.box_rc.top + pad_y;
                            let iw = ((ep.box_rc.right - ep.box_rc.left) - pad_x * 2).max(16);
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
                if pt_in_rect(plan.rc_list_clip, x, y) {
                    for row in &plan.rows {
                        if !pt_in_rect(row.card_rc, x, y) {
                            continue;
                        }
                        let (_, st) = &self.rows[row.idx];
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
                        return Some(HotSpot::DashRowBody(row.idx));
                    }
                }
                if pt_in_rect(plan.rc_toggle_startup, x, y) {
                    return Some(HotSpot::ToggleWinStartup);
                }
                if pt_in_rect(plan.rc_toggle_notifs, x, y) {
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
                for btn in &plan.footer_buttons {
                    if btn.enabled && pt_in_rect(btn.rc, x, y) {
                        return Some(btn.spot);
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
            active_mounts,
        );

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

        // 2. Main Drive Cards Area
        let saved = unsafe { SaveDC(cv.hdc) };
        unsafe {
            IntersectClipRect(
                cv.hdc,
                plan.rc_list_clip.left,
                plan.rc_list_clip.top,
                plan.rc_list_clip.right,
                plan.rc_list_clip.bottom,
            );
        }

        if self.rows.is_empty() {
            let empty_card = rect_dpi(22, 108, 736, 260, d);
            cv.draw_card(empty_card, r_card, p.bg_card, p.border_card);
            if self.fonts.icon_lg != 0 {
                cv.draw_text(
                    rect_dpi(360, 152, 60, 44, d),
                    ICON_CLOUD,
                    self.fonts.icon_lg,
                    p.accent_indicator,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );
            }
            cv.draw_text(
                rect_dpi(120, 206, 540, 28, d),
                t("dash.empty_title"),
                self.fonts.hero,
                p.text_primary,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
            cv.draw_text(
                rect_dpi(70, 240, 640, 36, d),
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
            for row in &plan.rows {
                if row.card_rc.bottom < plan.rc_list_clip.top
                    || row.card_rc.top > plan.rc_list_clip.bottom
                {
                    continue;
                }
                let (prof, st) = &self.rows[row.idx];
                let is_mounted = matches!(st, MountState::Mounted { .. });
                let is_busy = matches!(st, MountState::Connecting | MountState::Unmounting);
                let row_hovered = matches!(
                    self.hovered,
                    Some(HotSpot::DashRowBody(i))
                        | Some(HotSpot::DashRowMount(i))
                        | Some(HotSpot::DashRowExplore(i))
                        | Some(HotSpot::DashRowEdit(i))
                        | Some(HotSpot::DashRowDelete(i))
                    if i == row.idx
                );

                cv.draw_card(
                    row.card_rc,
                    r_card,
                    if row_hovered { p.bg_card_hover } else { p.bg_card },
                    p.border_card,
                );

                // Left Protocol Icon Tile (44x44)
                let (proto_tag, proto_glyph, tile_bg, tile_fg) =
                    backend_visual_spec(prof.backend_kind, p.is_dark);
                let tile_rc = rect(
                    row.card_rc.left + scale_dpi(14, d),
                    row.card_rc.top + scale_dpi(14, d),
                    scale_dpi(44, d),
                    scale_dpi(44, d),
                );
                cv.fill_round_rect_f(
                    tile_rc.left as f32,
                    tile_rc.top as f32,
                    (tile_rc.right - tile_rc.left) as f32,
                    (tile_rc.bottom - tile_rc.top) as f32,
                    scale_dpi(8, d) as f32,
                    tile_bg,
                );
                if self.fonts.icon_lg != 0 {
                    cv.draw_text(
                        tile_rc,
                        proto_glyph,
                        self.fonts.icon_lg,
                        tile_fg,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                } else {
                    cv.draw_text(
                        tile_rc,
                        proto_tag,
                        self.fonts.caption_bold,
                        tile_fg,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                }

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
                    cv.draw_pill_badge(
                        badge_rc,
                        &drv_text,
                        p.success_soft_bg,
                        p.success_text,
                        self.fonts.caption_bold,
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

                let title_str = if prof.read_only {
                    format!("{}  [{}]", prof.name, t("common.read_only_tag"))
                } else {
                    prof.name.clone()
                };
                cv.draw_text(
                    rect(
                        row.card_rc.left + scale_dpi(120, d),
                        row.card_rc.top + scale_dpi(11, d),
                        scale_dpi(348, d),
                        scale_dpi(24, d),
                    ),
                    &title_str,
                    self.fonts.section,
                    p.text_primary,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );

                // Second line: Endpoint + Live Status (including active staged upload count)
                let ep_summary = format_profile_endpoint_summary(prof);
                let (sub_line, sub_col) = match st {
                    MountState::Mounted { .. } => {
                        let pending_up = self.manager.profile_pending_uploads(&prof.id);
                        if pending_up > 0 {
                            (
                                tf(
                                    "dash.status_connected_uploading",
                                    &[
                                        ("count", &pending_up.to_string()),
                                        ("endpoint", ep_summary.as_str()),
                                    ],
                                ),
                                p.warning_text,
                            )
                        } else {
                            (
                                tf("dash.status_connected", &[("endpoint", ep_summary.as_str())]),
                                p.text_secondary,
                            )
                        }
                    }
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
                cv.draw_text(
                    rect(
                        row.card_rc.left + scale_dpi(70, d),
                        row.card_rc.top + scale_dpi(39, d),
                        scale_dpi(400, d),
                        scale_dpi(20, d),
                    ),
                    &sub_line,
                    self.fonts.caption,
                    sub_col,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );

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
                        t("dash.btn_busy"),
                        ButtonStyle::Secondary,
                        false,
                        false,
                        false,
                        self.fonts.caption_bold,
                        p,
                        d,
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
        }

        unsafe {
            RestoreDC(cv.hdc, saved);
        }

        // 3. Bottom System Preferences Bar (Startup | Tray Notifications | WinFsp / Language)
        cv.draw_card(plan.rc_bottom_bar, r_card, p.bg_card, p.border_card);
        cv.draw_text(
            rect_dpi(38, 548, 170, 46, d),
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
            scale_dpi(558, d),
            scale_dpi(584, d),
            p.border_divider,
        );
        cv.draw_text(
            rect_dpi(282, 548, 152, 46, d),
            t("dash.opt_notifications"),
            self.fonts.body,
            p.text_primary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        cv.draw_toggle_switch(
            plan.rc_toggle_notifs,
            self.val_notifications,
            self.hovered == Some(HotSpot::ToggleNotifications),
            true,
            p,
            d,
        );
        cv.draw_vline(
            scale_dpi(492, d),
            scale_dpi(558, d),
            scale_dpi(584, d),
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
                rect_dpi(504, 548, 114, 46, d),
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
            ButtonStyle::Secondary,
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
        let (ptag, _, pbg, pfg) = backend_visual_spec(cur_kind, p.is_dark);
        cv.draw_pill_badge(
            rect_dpi(306, 10, 92, 22, d),
            ptag,
            pbg,
            pfg,
            self.fonts.caption_bold,
        );

        cv.draw_icon_text_button(
            plan.rc_test_conn,
            ICON_SYNC,
            if self.test_conn_busy {
                t("edit.test_busy")
            } else {
                t("edit.test_conn")
            },
            ButtonStyle::Secondary,
            self.hovered == Some(HotSpot::EditTestConn),
            self.pressed == Some(HotSpot::EditTestConn),
            !self.test_conn_busy,
            &self.fonts,
            false,
            p,
            d,
        );
        if let Some(dup_rc) = plan.rc_duplicate {
            cv.draw_icon_text_button(
                dup_rc,
                ICON_COPY,
                t("common.duplicate"),
                ButtonStyle::Secondary,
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
                self.hovered == Some(HotSpot::InputBox(ep.hwnd)),
                !ep.read_only,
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

        // Card 2 contents: Auto-Mount | Read-Only Protection | Shared File Lock
        let oy = plan.rc_opts_card.top;
        let oh = plan.rc_opts_card.bottom - oy;
        cv.draw_text(
            rect(scale_dpi(36, d), oy, scale_dpi(174, d), oh),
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
            scale_dpi(266, d),
            oy + scale_dpi(9, d),
            oy + oh - scale_dpi(9, d),
            p.border_divider,
        );
        cv.draw_text(
            rect(scale_dpi(280, d), oy, scale_dpi(174, d), oh),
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
            scale_dpi(512, d),
            oy + scale_dpi(9, d),
            oy + oh - scale_dpi(9, d),
            p.border_divider,
        );
        let lock_enabled_ui = !self.val_readonly && cur_kind != ProfileBackendKind::HttpDir;
        cv.draw_text(
            rect(scale_dpi(526, d), oy, scale_dpi(142, d), oh),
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
                        scale_dpi(368, d),
                        toggle_rc.top - scale_dpi(4, d),
                        scale_dpi(290, d),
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
        cv.draw_hline(0, scale_dpi(CLIENT_W, d), scale_dpi(558, d), p.border_divider);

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

    fn show_dashboard_tools_menu(&mut self, hwnd: isize) {
        let plan = self.compute_dashboard_layout();
        let hmenu = unsafe { CreatePopupMenu() };
        if hmenu == 0 {
            return;
        }
        let w_export = to_wide(t("dash.tools.export"));
        let w_import = to_wide(t("dash.tools.import"));
        let cur_owner = self.manager.effective_lock_owner_label();
        let w_owner = to_wide(&tf("dash.tools.lock_name", &[("owner", cur_owner.as_str())]));
        unsafe {
            AppendMenuW(hmenu, MF_STRING, 1, w_export.as_ptr());
            AppendMenuW(hmenu, MF_STRING, 2, w_import.as_ptr());
            AppendMenuW(hmenu, MF_SEPARATOR, 0, core::ptr::null());
            AppendMenuW(hmenu, MF_STRING, 3, w_owner.as_ptr());
        }
        let mut pt = POINT {
            x: plan.rc_btn_tools.left,
            y: plan.rc_btn_tools.bottom + 2,
        };
        unsafe {
            ClientToScreen(hwnd, &mut pt);
        }
        let chosen = unsafe {
            TrackPopupMenu(
                hmenu,
                TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RETURNCMD,
                pt.x,
                pt.y,
                0,
                hwnd,
                core::ptr::null(),
            )
        } as usize;
        unsafe {
            DestroyMenu(hmenu);
        }

        match chosen {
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

    fn open_dropdown_menu(
        &self,
        hwnd: isize,
        box_rc: RECT,
        items: &[&str],
        current: usize,
    ) -> Option<usize> {
        let hmenu = unsafe { CreatePopupMenu() };
        if hmenu == 0 {
            return None;
        }
        for (i, label) in items.iter().enumerate() {
            let w = to_wide(label);
            let flags = MF_STRING | if i == current { MF_CHECKED } else { 0 };
            unsafe {
                AppendMenuW(hmenu, flags, 100 + i, w.as_ptr());
            }
        }
        let d = self.effective_dpi();
        let mut pt = POINT {
            x: box_rc.left,
            y: box_rc.bottom + scale_dpi(2, d),
        };
        unsafe {
            ClientToScreen(hwnd, &mut pt);
        }
        let chosen = unsafe {
            TrackPopupMenu(
                hmenu,
                TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RETURNCMD,
                pt.x,
                pt.y,
                0,
                hwnd,
                core::ptr::null(),
            )
        } as usize;
        unsafe {
            DestroyMenu(hmenu);
        }
        if chosen >= 100 && (chosen - 100) < items.len() {
            Some(chosen - 100)
        } else {
            None
        }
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
            HotSpot::DashRowBody(_) => {}
            HotSpot::DashRowMount(idx) => {
                if let Some((prof, st)) = self.rows.get(idx).cloned() {
                    if matches!(st, MountState::Mounted { .. }) {
                        self.manager.start_unmount_async(&prof.id);
                    } else if is_winfsp_missing() {
                        prompt_winfsp_install_guide(hwnd);
                    } else {
                        self.banner = None;
                        self.manager.start_mount_async(&prof.id);
                    }
                }
            }
            HotSpot::DashRowExplore(idx) => {
                if let Some((_, st)) = self.rows.get(idx) {
                    if let Some(drv) = st.mounted_drive() {
                        shell_open(&format!("{drv}\\"));
                    }
                }
            }
            HotSpot::DashRowEdit(idx) => {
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
                let next = !self.val_notifications;
                match self.manager.set_notifications_enabled(next) {
                    Ok(()) => self.val_notifications = next,
                    Err(e) => self.set_banner(BannerKind::Error, e, 10),
                }
            }
            HotSpot::WinFspInstallBtn => {
                prompt_winfsp_install_guide(hwnd);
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
                    self.open_dropdown_menu(hwnd, plan.rc_lang_dropdown, &labels, cur_idx)
                {
                    let (chosen_code, _) = options[chosen_idx];
                    if let Err(e) = self.manager.set_language_preference(chosen_code) {
                        self.set_banner(BannerKind::Error, e, 10);
                    } else {
                        self.banner = None;
                        self.sync_edit_controls();
                    }
                }
            }

            // ─── EditProfile Actions ─────────────────────────────────────
            HotSpot::EditBack | HotSpot::EditCancel => {
                self.enter_dashboard();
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
                    }
                }
                Err(e) => self.set_banner(BannerKind::Error, e, 12),
            },
            HotSpot::ToggleAutoMount => {
                self.val_automount = !self.val_automount;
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
                    self.open_dropdown_menu(hwnd, dd.box_rc, &backends, self.sel_backend_idx)
                {
                    if new_idx != self.sel_backend_idx {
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
                let labels: Vec<String> = self
                    .drive_choices
                    .iter()
                    .map(|d| {
                        if d == "*" {
                            String::from(t("common.auto_assign"))
                        } else {
                            tf("common.network_drive_full", &[("drive", d.as_str())])
                        }
                    })
                    .collect();
                let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
                if let Some(new_idx) =
                    self.open_dropdown_menu(hwnd, dd.box_rc, &refs, self.sel_drive_idx)
                {
                    self.sel_drive_idx = new_idx;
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
                    self.open_dropdown_menu(hwnd, dd.box_rc, &items, self.sel_auth_idx)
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
                    self.open_dropdown_menu(hwnd, dd.box_rc, &items, self.sel_hostkey_idx)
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
                ProfileBackendKind::GoogleDrive | ProfileBackendKind::OneDrive => {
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
                ProfileBackendKind::GoogleDrive | ProfileBackendKind::OneDrive => {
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
                _ => {}
            },
            HotSpot::BtnOAuthLogin => {
                let kind = self.current_backend();
                self.start_or_cancel_oauth_login(hwnd, kind);
            }
        }
    }

    // ─── Draft Capture, Connection Test & OAuth Flows ────────────────────

    fn collect_draft_profile(
        &mut self,
        hwnd: isize,
        clear_secret_box: bool,
    ) -> Result<DriveProfile, String> {
        let mut p = self.editing_profile.clone();
        p.name = get_control_text(self.ed_name).trim().to_string();
        if p.name.is_empty() {
            p.name = String::from(t("err.test_drive_placeholder"));
        }
        p.backend_kind = self.current_backend();
        p.drive_letter = self
            .drive_choices
            .get(self.sel_drive_idx)
            .cloned()
            .unwrap_or_else(|| String::from("*"));
        p.volume_label = get_control_text(self.ed_label).trim().to_string();
        p.auto_mount = self.val_automount;
        p.read_only = self.val_readonly;
        p.file_lock_enabled = self.val_file_lock && !self.val_readonly && p.backend_kind != ProfileBackendKind::HttpDir;

        self.capture_current_backend_fields_into(&mut p);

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

        Ok(p)
    }

    fn collect_and_save(&mut self, hwnd: isize) -> Result<String, String> {
        if get_control_text(self.ed_name).trim().is_empty() {
            unsafe {
                SetFocus(self.ed_name);
            }
            return Err(String::from(t("err.drive_name_required")));
        }
        let p = self.collect_draft_profile(hwnd, true)?;
        let saved_id = p.id.clone();
        self.manager.upsert_profile(p.clone())?;
        self.editing_profile = p;
        self.rows = self.manager.snapshot();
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

        self.test_conn_busy = true;
        self.set_banner(BannerKind::Info, t("banner.testing_connection"), 30);

        let res_slot = self.test_conn_result.clone();
        std::thread::Builder::new()
            .name(String::from("velomount-conn-test"))
            .spawn(move || {
                let outcome = test_profile_connection(&draft);
                *res_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(outcome);
                if unsafe { IsWindow(hwnd) } != 0 {
                    unsafe {
                        let _ = PostMessageW(hwnd, WM_APP_TEST_CONN_DONE, 0, 0);
                    }
                }
            })
            .ok();
    }

    fn handle_connection_test_finished(&mut self) {
        self.test_conn_busy = false;
        let Some(outcome) = self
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
            Err(err_msg) => {
                self.set_banner(
                    BannerKind::Error,
                    tf("banner.test_failed", &[("error", err_msg.as_str())]),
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
            self.set_banner(BannerKind::Info, t("banner.oauth_cancelled"), 6);
            return;
        }

        let provider = match kind {
            ProfileBackendKind::GoogleDrive => OAuthProvider::GoogleDrive,
            ProfileBackendKind::OneDrive => OAuthProvider::OneDrive,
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
                    self.editing_profile.encrypted_secret_hex.clear();
                    self.editing_profile
                        .set_oauth_refresh_token_plaintext(rt.expose())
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
                    st.window_active = (w_param & 0xFFFF) != 0;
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
                    let active = (w_param & 0xFFFF) != 0;
                    if st.window_active != active {
                        st.window_active = active;
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_NCHITTEST => {
                let def_ht = unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) };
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
                st.hit_test_nc_zone(pt.x, pt.y)
            }
            WM_NCMOUSEMOVE => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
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
                    st.palette = FluentPalette::from_system();
                    st.brushes = FluentBrushes::new(&st.palette);
                    enable_win11_custom_titlebar(hwnd, &st.palette);
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                }
                0
            }
            WM_TIMER => {
                if !ptr.is_null() && w_param == TIMER_STATUS_REFRESH {
                    let st = unsafe { &mut *ptr };
                    if st
                        .banner
                        .as_ref()
                        .is_some_and(|b| Instant::now() >= b.expires_at)
                    {
                        st.banner = None;
                        st.sync_edit_controls();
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
                    unsafe { &mut *ptr }.handle_connection_test_finished();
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
                            | HotSpot::DashRowBody(_) => IDC_ARROW,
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
                    let next = st.hit_test(x, y);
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
                        let delta = ((w_param >> 16) & 0xFFFF) as i16 as i32;
                        let max_scroll = ((st.rows.len() as i32) * 80 - 460).max(0);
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
            WM_LBUTTONDOWN => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let x = (l_param & 0xFFFF) as i16 as i32;
                    let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                    let hit = st.hit_test(x, y);
                    st.pressed = hit;
                    if let Some(HotSpot::InputBox(ed_h)) = hit {
                        unsafe {
                            SetFocus(ed_h);
                        }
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
                    let x = (l_param & 0xFFFF) as i16 as i32;
                    let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                    if let Some(HotSpot::DashRowBody(idx)) = st.hit_test(x, y) {
                        if let Some((prof, _)) = st.rows.get(idx).cloned() {
                            st.enter_edit_profile(prof, false);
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
                    let hit = st.hit_test(x, y);
                    let was = st.pressed.take();
                    if let Some(spot) = hit.filter(|_| hit == was) {
                        if !matches!(spot, HotSpot::InputBox(_)) {
                            st.handle_hotspot_click(hwnd, spot);
                        }
                    }
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                }
                0
            }
            WM_COMMAND => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let id = w_param & 0xFFFF;
                    let code = ((w_param >> 16) & 0xFFFF) as u16;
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
                            st.enter_dashboard();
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
                unsafe {
                    DestroyWindow(hwnd);
                }
                0
            }
            WM_NCDESTROY => {
                SETTINGS_HWND.store(0, Ordering::Release);
                unsafe {
                    KillTimer(hwnd, TIMER_STATUS_REFRESH);
                }
                let raw =
                    unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) } as *mut SettingsState;
                if !raw.is_null() {
                    let st = unsafe { Box::from_raw(raw) };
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
        | ProfileBackendKind::OneDrive => ("", "", ""),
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

    let mut msg = MSG::default();
    while unsafe { IsWindow(dlg) } != 0 {
        let r = unsafe { GetMessageW(&mut msg, 0, 0, 0) };
        if r <= 0 {
            break;
        }
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    unsafe {
        if owner_hwnd != 0 {
            EnableWindow(owner_hwnd, 1);
            SetForegroundWindow(owner_hwnd);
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
            _ => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
        }
    })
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
        for lang_code in ["en", "ko"] {
            crate::i18n::set_language_preference(lang_code);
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

        let f_body = st.fonts.body;
        let f_body_bold = st.fonts.body_bold;
        let failures = std::cell::RefCell::new(Vec::<String>::new());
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

            // Dashboard drive row action button
            let row_mount_rc = rect_dpi(500, 0, 112, 34, d);
            check_icon_btn_fits(loc.code, row_mount_rc, t("dash.btn_connect"), true);
            check_icon_btn_fits(loc.code, row_mount_rc, t("dash.btn_disconnect"), true);
            check_text_fits(loc.code, row_mount_rc, t("dash.btn_busy"), st.fonts.caption_bold, 8);

            // Dashboard bottom bar labels & WinFsp / Language controls
            check_text_fits(loc.code, rect_dpi(38, 548, 170, 46, d), t("dash.opt_startup"), st.fonts.body, 4);
            check_text_fits(loc.code, rect_dpi(282, 548, 152, 46, d), t("dash.opt_notifications"), st.fonts.body, 4);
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
                check_text_fits(&tag, rect_dpi(306, 10, 92, 22, d), ptag, st.fonts.caption_bold, 6);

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
                    check_text_fits(&tag, rect_dpi(368, 0, 290, 28, d), opt_title, st.fonts.body, 4);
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

            // Mounted footer buttons, OAuth cancel button, Card 2 option labels & About buttons
            check_text_fits(loc.code, rect_dpi(538, 567, 130, 32, d), t("common.save_changes"), st.fonts.body_bold, 8);
            check_text_fits(loc.code, rect_dpi(676, 567, 82, 32, d), t("common.back"), st.fonts.body, 8);
            check_icon_btn_fits(loc.code, rect_dpi(200, 0, 248, 28, d), t("edit.btn.oauth_cancel"), true);
            check_text_fits(loc.code, rect_dpi(36, 0, 174, 42, d), t("edit.opt.auto_mount"), st.fonts.body, 4);
            check_text_fits(loc.code, rect_dpi(280, 0, 174, 42, d), t("edit.opt.read_only"), st.fonts.body, 4);
            check_text_fits(loc.code, rect_dpi(526, 0, 142, 42, d), t("edit.opt.file_lock"), st.fonts.body, 4);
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
        st.val_notifications = true;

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

            let p_sftp = DriveProfile {
                id: String::from("demo-sftp"),
                name: String::from(if is_ko {
                    "집 시놀로지 NAS (SFTP)"
                } else {
                    "Home Synology NAS"
                }),
                drive_letter: String::from("Z:"),
                volume_label: String::from("HomeNAS"),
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
}
