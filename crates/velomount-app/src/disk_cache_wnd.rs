// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! On-demand Windows 11 Fluent 2-Tab `SSD Block Cache` Settings & Efficiency Report window.
//!
//! - **Tab 1 (`Settings`):** Configures the global shared persistent L2 SSD cache pool (local NVMe
//!   or Thunderbolt/USB external SSD), 3-tier `S3-FIFO` admission presets (`Performance`, `Balanced`,
//!   `Endurance`), optional hardware-accelerated AEAD block encryption, and live status + 1-line verdict.
//! - **Tab 2 (`Efficiency Report`):** Plain-language 1-line effectiveness assessment (with 1-click
//!   actionable preset tip), 3-tier `L1 RAM / L2 SSD / Remote` stacked distribution bar, 4 cumulative
//!   benefit KPI cards (traffic saved, estimated time saved, read/write ratio, TBW wear avoided), and
//!   a 14-day interactive daily bar chart rendered natively via `gdiplus.dll`.
//! - **Zero Resident Bloat:** Completely destroyed (`DestroyWindow` + working-set trim) on close.

use core::mem::{size_of, zeroed};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::Arc;

use velomount_core::{
    cpu_supports_aes_ni, epoch_day_to_month_day, DiskCacheStats, DiskCacheVerdict,
};

use crate::about_wnd::velomount_disk_cache_guide_url;
use crate::config::{default_disk_cache_dir, DiskCachePresetKind};
use crate::fluent_ui::{
    apply_win11_window_theme, pt_in_rect, rect, rect_dpi, ButtonStyle, Color, FluentBrushes,
    FluentCanvas, FluentFonts, FluentPalette, ICON_DELETE, ICON_FOLDER_OPEN, ICON_HARD_DRIVE,
    ICON_HELP, ICON_INFO, ICON_SETTINGS, ICON_SHIELD, ICON_SYNC,
};
use crate::i18n::{t, tf};
use crate::manager::{format_human_bytes, MountManager};
use crate::win32_ui::{
    catch_wndproc, get_control_text, pick_folder, scale_dpi, set_control_text, set_edit_cue_banner,
    shell_open, to_wide, trim_working_set, AdjustWindowRectEx, BeginPaint, CreateWindowExW,
    DefWindowProcW, DestroyWindow, EnableWindow, EndPaint, GetClientRect, GetDpiForSystem,
    GetDpiForWindow, GetFocus, GetModuleHandleW, GetSystemMetrics, GetWindowLongPtrW,
    InvalidateRect, IsWindow, KillTimer, LoadCursorW, MessageBoxW, RegisterClassExW,
    ReleaseCapture, SendMessageW, SetBkColor, SetCapture, SetCursor, SetForegroundWindow,
    SetTextColor, SetTimer, SetWindowLongPtrW, SetWindowTextW, ShowWindow, TrackMouseEvent,
    UpdateWindow, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_RIGHT, DT_SINGLELINE, DT_VCENTER,
    EN_KILLFOCUS, EN_SETFOCUS, ES_AUTOHSCROLL, GWLP_USERDATA, IDC_ARROW, IDC_HAND, IDYES,
    MB_ICONINFORMATION, MB_OK, MB_YESNO, PAINTSTRUCT, RECT, SW_HIDE, SW_RESTORE, SW_SHOW,
    TME_LEAVE, TRACKMOUSEEVENT, VK_ESCAPE, WM_ACTIVATE, WM_CAPTURECHANGED, WM_CLOSE, WM_COMMAND,
    WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_ERASEBKGND, WM_KEYDOWN, WM_LBUTTONDOWN, WM_LBUTTONUP,
    WM_MOUSELEAVE,
    WM_MOUSEMOVE, WM_NCDESTROY, WM_PAINT, WM_SETCURSOR, WM_SETFONT, WM_SETTINGCHANGE, WM_TIMER,
    WNDCLASSEXW, WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU,
    WS_TABSTOP, WS_VISIBLE,
};

const ES_NUMBER: u32 = 0x2000;
const MB_ICONQUESTION: u32 = 0x0000_0020;

const DCACHE_CLASS_NAME: &str = "VeloMountDiskCacheWnd";
const CLIENT_W: i32 = 620;
const CLIENT_H: i32 = 592;
const TIMER_STATS_POLL: usize = 61;

const IDC_ED_DIR: isize = 3101;
const IDC_ED_MAX_GIB: isize = 3102;
const IDC_ED_MIN_FREE: isize = 3103;

const QUICK_GIB_PRESETS: [u64; 5] = [16, 32, 64, 128, 256];

static CLASS_REGISTERED: AtomicBool = AtomicBool::new(false);
static DCACHE_HWND: AtomicIsize = AtomicIsize::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DcTab {
    Settings,
    Report,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DcHot {
    TabSettings,
    TabReport,
    ToggleEnabled,
    BtnBrowseDir,
    ChipGib(usize),
    PresetPerf,
    PresetBal,
    PresetEndur,
    ToggleEncrypt,
    BtnRetryDrive,
    BtnOpenReport,
    BtnSwitchEndurance,
    ChartDay(usize),
    BtnClear,
    BtnGuide,
    BtnSave,
    BtnCancel,
}

struct DiskCacheWndState {
    dpi: u32,
    palette: FluentPalette,
    brushes: FluentBrushes,
    fonts: FluentFonts,
    manager: Arc<MountManager>,

    active_tab: DcTab,

    // Draft form state
    val_enabled: bool,
    val_preset: DiskCachePresetKind,
    val_encrypt: bool,

    // Child EDIT handles (visible only on `DcTab::Settings`)
    ed_dir: isize,
    ed_max_gib: isize,
    ed_min_free: isize,
    focused_edit: isize,

    // Cached live stats snapshot
    live_stats: Option<DiskCacheStats>,

    hovered: Option<DcHot>,
    pressed: Option<DcHot>,
    tracking_mouse: bool,
}

pub fn disk_cache_window_hwnd() -> isize {
    let h = DCACHE_HWND.load(Ordering::Acquire);
    if h != 0 && unsafe { IsWindow(h) } != 0 {
        h
    } else {
        0
    }
}

pub fn close_disk_cache_wnd_if_open() {
    let h = disk_cache_window_hwnd();
    if h != 0 {
        unsafe {
            DestroyWindow(h);
        }
    }
}

pub fn refresh_disk_cache_wnd_if_open() {
    let h = disk_cache_window_hwnd();
    if h != 0 {
        let ptr = unsafe { GetWindowLongPtrW(h, GWLP_USERDATA) } as *mut DiskCacheWndState;
        if !ptr.is_null() {
            let st = unsafe { &mut *ptr };
            if st.fonts.refresh_if_locale_changed(st.dpi) {
                for eh in [st.ed_dir, st.ed_max_gib, st.ed_min_free] {
                    if eh != 0 {
                        unsafe {
                            SendMessageW(eh, WM_SETFONT, st.fonts.body as usize, 1);
                        }
                    }
                }
            }
        }
        let title_w = to_wide(t("dcache.title"));
        unsafe {
            SetWindowTextW(h, title_w.as_ptr());
            InvalidateRect(h, core::ptr::null(), 0);
        }
    }
}

pub fn show_disk_cache_window(
    manager: Arc<MountManager>,
    owner_hwnd: isize,
    app_icon: isize,
) -> isize {
    let existing = disk_cache_window_hwnd();
    if existing != 0 {
        unsafe {
            ShowWindow(existing, SW_RESTORE);
            ShowWindow(existing, SW_SHOW);
            SetForegroundWindow(existing);
        }
        return existing;
    }

    let h_inst = unsafe { GetModuleHandleW(core::ptr::null()) };
    let cls_w = to_wide(DCACHE_CLASS_NAME);
    if !CLASS_REGISTERED.swap(true, Ordering::SeqCst) {
        let wc = WNDCLASSEXW {
            cb_size: size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfn_wnd_proc: Some(disk_cache_wnd_proc),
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

    let win_style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
    let mut frame = rect(0, 0, scale_dpi(CLIENT_W, dpi), scale_dpi(CLIENT_H, dpi));
    unsafe {
        AdjustWindowRectEx(&mut frame, win_style, 0, 0);
    }
    let w = frame.right - frame.left;
    let h = frame.bottom - frame.top;
    let x = ((unsafe { GetSystemMetrics(0) } - w) / 2).max(32);
    let y = ((unsafe { GetSystemMetrics(1) } - h) / 2).max(32);

    let title_w = to_wide(t("dcache.title"));
    let hwnd = unsafe {
        CreateWindowExW(
            0,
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
    if hwnd == 0 {
        return 0;
    }

    let palette = FluentPalette::from_system();
    apply_win11_window_theme(hwnd, &palette);
    let brushes = FluentBrushes::new(&palette);
    let fonts = FluentFonts::new(dpi);

    let cfg = manager.disk_cache_config();
    let live_stats = manager.disk_cache_stats(cfg.enabled);

    let edit_cls = to_wide("EDIT");
    let make_edit = |box_rc: RECT, id: isize, numeric: bool| -> isize {
        let mut style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL;
        if numeric {
            style |= ES_NUMBER;
        }
        let pad_x = scale_dpi(8, dpi);
        let pad_y = scale_dpi(5, dpi);
        let eh = unsafe {
            CreateWindowExW(
                0,
                edit_cls.as_ptr(),
                core::ptr::null(),
                style,
                box_rc.left + pad_x,
                box_rc.top + pad_y,
                (box_rc.right - box_rc.left - pad_x * 2).max(16),
                (box_rc.bottom - box_rc.top - pad_y * 2).max(16),
                hwnd,
                id,
                h_inst,
                core::ptr::null_mut(),
            )
        };
        if eh != 0 {
            unsafe {
                SendMessageW(eh, WM_SETFONT, fonts.body as usize, 1);
            }
        }
        eh
    };

    let rc_dir = rect_dpi(152, 138, 334, 28, dpi);
    let rc_max = rect_dpi(152, 208, 72, 28, dpi);
    let rc_min_free = rect_dpi(506, 208, 62, 28, dpi);

    let ed_dir = make_edit(rc_dir, IDC_ED_DIR, false);
    let ed_max_gib = make_edit(rc_max, IDC_ED_MAX_GIB, true);
    let ed_min_free = make_edit(rc_min_free, IDC_ED_MIN_FREE, true);

    set_control_text(ed_dir, &cfg.cache_dir);
    set_edit_cue_banner(ed_dir, &default_disk_cache_dir().to_string_lossy());
    set_control_text(ed_max_gib, &cfg.max_size_gib.to_string());
    set_control_text(ed_min_free, &cfg.min_free_gib.to_string());

    let mut state = Box::new(DiskCacheWndState {
        dpi,
        palette,
        brushes,
        fonts,
        manager,
        active_tab: DcTab::Settings,
        val_enabled: cfg.enabled,
        val_preset: cfg.preset,
        val_encrypt: cfg.encrypt_blocks,
        ed_dir,
        ed_max_gib,
        ed_min_free,
        focused_edit: 0,
        live_stats,
        hovered: None,
        pressed: None,
        tracking_mouse: false,
    });
    state.sync_edit_controls();

    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(state) as isize);
        SetTimer(hwnd, TIMER_STATS_POLL, 1000, core::ptr::null());
        DCACHE_HWND.store(hwnd, Ordering::Release);
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        SetForegroundWindow(hwnd);
    }
    hwnd
}

/// Formats seconds saved into a concise localized human duration (e.g. `"42s"`, `"5m 12s"`, `"1h 18m"`).
fn format_saved_duration(secs: f64) -> String {
    if secs < 1.0 {
        return String::from(t("dcache.time_under_1s"));
    }
    let total = secs.round() as u64;
    let h = total / 3600;
    let m = (total % 3600) / 60;
    let s = total % 60;
    if h > 0 {
        tf("dcache.time_hm", &[("h", &h.to_string()), ("m", &m.to_string())])
    } else if m > 0 {
        tf("dcache.time_ms", &[("m", &m.to_string()), ("s", &s.to_string())])
    } else {
        tf("dcache.time_s", &[("s", &s.to_string())])
    }
}

/// Resolves localized `(title, detail, bg, border, fg)` styling for a [`DiskCacheVerdict`].
fn verdict_presentation(
    stats: Option<&DiskCacheStats>,
    p: &FluentPalette,
) -> (String, String, Color, Color, Color) {
    let Some(st) = stats else {
        return (
            String::from(t("dcache.verdict.inactive_title")),
            String::from(t("dcache.verdict.inactive_desc")),
            p.bg_card_subtle,
            p.border_card,
            p.text_secondary,
        );
    };
    let saved_str = format_human_bytes(st.bytes_read_from_ssd);
    let time_str = format_saved_duration(st.estimated_time_saved_secs());
    let hit_str = format!("{:.1}%", st.hit_rate_percent());
    match st.verdict() {
        DiskCacheVerdict::Inactive => (
            String::from(t("dcache.verdict.degraded_title")),
            String::from(t("dcache.verdict.degraded_desc")),
            p.warning_soft_bg,
            p.warning_border,
            p.warning_text,
        ),
        DiskCacheVerdict::WarmingUp => (
            String::from(t("dcache.verdict.warming_title")),
            String::from(t("dcache.verdict.warming_desc")),
            p.bg_card_subtle,
            p.border_card,
            p.text_primary,
        ),
        DiskCacheVerdict::HighlyEffective => (
            String::from(t("dcache.verdict.high_title")),
            tf(
                "dcache.verdict.high_desc",
                &[
                    ("saved", saved_str.as_str()),
                    ("time", time_str.as_str()),
                    ("hit_rate", hit_str.as_str()),
                ],
            ),
            p.success_soft_bg,
            p.success_border,
            p.success_text,
        ),
        DiskCacheVerdict::ModerateBenefit => (
            String::from(t("dcache.verdict.moderate_title")),
            tf(
                "dcache.verdict.moderate_desc",
                &[("saved", saved_str.as_str()), ("hit_rate", hit_str.as_str())],
            ),
            p.bg_nav_selected,
            p.accent_indicator,
            p.text_primary,
        ),
        DiskCacheVerdict::SuggestEndurance => (
            String::from(t("dcache.verdict.suggest_endur_title")),
            String::from(t("dcache.verdict.suggest_endur_desc")),
            p.warning_soft_bg,
            p.warning_border,
            p.warning_text,
        ),
        DiskCacheVerdict::LowFit => (
            String::from(t("dcache.verdict.low_fit_title")),
            String::from(t("dcache.verdict.low_fit_desc")),
            p.warning_soft_bg,
            p.warning_border,
            p.warning_text,
        ),
    }
}

impl DiskCacheWndState {
    fn sync_edit_controls(&mut self) {
        let show = if self.active_tab == DcTab::Settings {
            SW_SHOW
        } else {
            SW_HIDE
        };
        let en = i32::from(self.val_enabled);
        for eh in [self.ed_dir, self.ed_max_gib, self.ed_min_free] {
            unsafe {
                ShowWindow(eh, show);
                EnableWindow(eh, en);
            }
        }
    }

    // ─── Shared Top Tab Bar & Footer (620 x 592 logical px) ──────────────

    fn rc_tab_bar(&self) -> RECT {
        rect_dpi(18, 12, 584, 34, self.dpi)
    }

    fn rc_tab_settings(&self) -> RECT {
        rect_dpi(22, 16, 286, 26, self.dpi)
    }

    fn rc_tab_report(&self) -> RECT {
        rect_dpi(312, 16, 286, 26, self.dpi)
    }

    fn rc_btn_clear(&self) -> RECT {
        rect_dpi(18, 546, 128, 32, self.dpi)
    }

    fn rc_btn_guide(&self) -> RECT {
        rect_dpi(154, 546, 122, 32, self.dpi)
    }

    fn rc_btn_cancel(&self) -> RECT {
        rect_dpi(418, 546, 86, 32, self.dpi)
    }

    fn rc_btn_save(&self) -> RECT {
        rect_dpi(512, 546, 90, 32, self.dpi)
    }

    // ─── Tab 1: Settings Geometry ────────────────────────────────────────

    fn rc_card_main(&self) -> RECT {
        rect_dpi(18, 58, 584, 124, self.dpi)
    }

    fn rc_toggle_enabled(&self) -> RECT {
        rect_dpi(544, 74, 42, 22, self.dpi)
    }

    fn rc_dir_box(&self) -> RECT {
        rect_dpi(152, 138, 334, 28, self.dpi)
    }

    fn rc_btn_browse(&self) -> RECT {
        rect_dpi(494, 138, 92, 28, self.dpi)
    }

    fn rc_card_policy(&self) -> RECT {
        rect_dpi(18, 192, 584, 198, self.dpi)
    }

    fn rc_max_gib_box(&self) -> RECT {
        rect_dpi(152, 208, 72, 28, self.dpi)
    }

    fn rc_min_free_box(&self) -> RECT {
        rect_dpi(506, 208, 62, 28, self.dpi)
    }

    fn rc_gib_chip(&self, idx: usize) -> RECT {
        let x = 152 + (idx as i32) * 86;
        rect_dpi(x, 244, 80, 24, self.dpi)
    }

    fn rc_preset_btn(&self, idx: usize) -> RECT {
        let x = 152 + (idx as i32) * 146;
        rect_dpi(x, 286, 140, 28, self.dpi)
    }

    fn rc_toggle_encrypt(&self) -> RECT {
        rect_dpi(544, 354, 42, 22, self.dpi)
    }

    fn rc_card_stats_compact(&self) -> RECT {
        rect_dpi(18, 400, 584, 132, self.dpi)
    }

    fn rc_btn_retry_or_report(&self) -> RECT {
        rect_dpi(466, 410, 120, 26, self.dpi)
    }

    // ─── Tab 2: Efficiency Report Geometry ───────────────────────────────

    fn rc_rep_verdict_card(&self) -> RECT {
        rect_dpi(18, 58, 584, 74, self.dpi)
    }

    fn rc_rep_switch_endurance(&self) -> RECT {
        rect_dpi(436, 79, 152, 30, self.dpi)
    }

    fn rc_rep_dist_card(&self) -> RECT {
        rect_dpi(18, 142, 584, 84, self.dpi)
    }

    fn rc_rep_kpi_card(&self, idx: usize) -> RECT {
        let x = 18 + (idx as i32) * 148;
        rect_dpi(x, 236, 140, 74, self.dpi)
    }

    fn rc_rep_chart_card(&self) -> RECT {
        rect_dpi(18, 320, 584, 212, self.dpi)
    }

    fn rc_chart_plot(&self) -> RECT {
        rect_dpi(72, 366, 514, 130, self.dpi)
    }

    fn rc_chart_day_col(&self, idx: usize, count: usize) -> RECT {
        let plot = self.rc_chart_plot();
        let n = count.max(1) as i32;
        let pw = (plot.right - plot.left).max(14);
        let left = plot.left + (idx as i32) * pw / n;
        let right = plot.left + ((idx as i32) + 1) * pw / n;
        RECT {
            left,
            top: plot.top,
            right,
            bottom: plot.bottom + scale_dpi(22, self.dpi),
        }
    }

    fn hit_test(&self, x: i32, y: i32) -> Option<DcHot> {
        if pt_in_rect(self.rc_tab_settings(), x, y) {
            return Some(DcHot::TabSettings);
        }
        if pt_in_rect(self.rc_tab_report(), x, y) {
            return Some(DcHot::TabReport);
        }
        if pt_in_rect(self.rc_btn_clear(), x, y) {
            return Some(DcHot::BtnClear);
        }
        if pt_in_rect(self.rc_btn_guide(), x, y) {
            return Some(DcHot::BtnGuide);
        }
        if pt_in_rect(self.rc_btn_cancel(), x, y) {
            return Some(DcHot::BtnCancel);
        }
        if pt_in_rect(self.rc_btn_save(), x, y) {
            return Some(DcHot::BtnSave);
        }

        match self.active_tab {
            DcTab::Settings => {
                if pt_in_rect(self.rc_toggle_enabled(), x, y) {
                    return Some(DcHot::ToggleEnabled);
                }
                if self.val_enabled {
                    if pt_in_rect(self.rc_btn_browse(), x, y) {
                        return Some(DcHot::BtnBrowseDir);
                    }
                    for idx in 0..QUICK_GIB_PRESETS.len() {
                        if pt_in_rect(self.rc_gib_chip(idx), x, y) {
                            return Some(DcHot::ChipGib(idx));
                        }
                    }
                    if pt_in_rect(self.rc_preset_btn(0), x, y) {
                        return Some(DcHot::PresetPerf);
                    }
                    if pt_in_rect(self.rc_preset_btn(1), x, y) {
                        return Some(DcHot::PresetBal);
                    }
                    if pt_in_rect(self.rc_preset_btn(2), x, y) {
                        return Some(DcHot::PresetEndur);
                    }
                    if pt_in_rect(self.rc_toggle_encrypt(), x, y) {
                        return Some(DcHot::ToggleEncrypt);
                    }
                }
                if let Some(ref st) = self.live_stats {
                    if pt_in_rect(self.rc_btn_retry_or_report(), x, y) {
                        return Some(if !st.healthy {
                            DcHot::BtnRetryDrive
                        } else {
                            DcHot::BtnOpenReport
                        });
                    }
                }
            }
            DcTab::Report => {
                if let Some(ref st) = self.live_stats {
                    if st.verdict() == DiskCacheVerdict::SuggestEndurance
                        && pt_in_rect(self.rc_rep_switch_endurance(), x, y)
                    {
                        return Some(DcHot::BtnSwitchEndurance);
                    }
                    let count = st.daily_history.len();
                    for idx in 0..count {
                        if pt_in_rect(self.rc_chart_day_col(idx, count), x, y) {
                            return Some(DcHot::ChartDay(idx));
                        }
                    }
                }
            }
        }
        None
    }

    fn save_draft_settings(&mut self, hwnd: isize, close_on_ok: bool) {
        let dir_txt = get_control_text(self.ed_dir).trim().to_string();
        let max_gib = get_control_text(self.ed_max_gib)
            .trim()
            .parse::<u64>()
            .unwrap_or(16)
            .clamp(1, 1024);
        let min_free = get_control_text(self.ed_min_free)
            .trim()
            .parse::<u64>()
            .unwrap_or(5)
            .min(256);

        let mut prev = self.manager.disk_cache_config();
        prev.enabled = self.val_enabled;
        prev.cache_dir = if dir_txt.is_empty() {
            default_disk_cache_dir().to_string_lossy().into_owned()
        } else {
            dir_txt
        };
        prev.max_size_gib = max_gib;
        prev.min_free_gib = min_free;
        prev.preset = self.val_preset;
        prev.encrypt_blocks = self.val_encrypt;

        match self.manager.update_disk_cache_config(prev) {
            Ok(has_active_mounts) => {
                self.live_stats = self.manager.disk_cache_stats(self.val_enabled);
                if has_active_mounts {
                    let tw = to_wide(t("dcache.title"));
                    let bw = to_wide(t("dcache.saved_reconnect_hint"));
                    unsafe {
                        MessageBoxW(hwnd, bw.as_ptr(), tw.as_ptr(), MB_OK | MB_ICONINFORMATION);
                    }
                }
                if close_on_ok {
                    unsafe {
                        DestroyWindow(hwnd);
                    }
                }
            }
            Err(e) => {
                let tw = to_wide(t("dcache.title"));
                let bw = to_wide(&e);
                unsafe {
                    MessageBoxW(hwnd, bw.as_ptr(), tw.as_ptr(), MB_OK | MB_ICONINFORMATION);
                }
            }
        }
    }

    fn handle_click(&mut self, hwnd: isize, spot: DcHot) {
        match spot {
            DcHot::TabSettings => {
                self.active_tab = DcTab::Settings;
                self.sync_edit_controls();
            }
            DcHot::TabReport | DcHot::BtnOpenReport => {
                self.active_tab = DcTab::Report;
                self.live_stats = self.manager.disk_cache_stats(self.val_enabled);
                self.sync_edit_controls();
            }
            DcHot::ToggleEnabled => {
                self.val_enabled = !self.val_enabled;
                self.sync_edit_controls();
            }
            DcHot::BtnBrowseDir => {
                if let Some(folder) = pick_folder(hwnd, t("dcache.pick_folder_title")) {
                    set_control_text(self.ed_dir, &folder.to_string_lossy());
                }
            }
            DcHot::ChipGib(idx) => {
                if let Some(&gib) = QUICK_GIB_PRESETS.get(idx) {
                    set_control_text(self.ed_max_gib, &gib.to_string());
                }
            }
            DcHot::PresetPerf => self.val_preset = DiskCachePresetKind::Performance,
            DcHot::PresetBal => self.val_preset = DiskCachePresetKind::Balanced,
            DcHot::PresetEndur => self.val_preset = DiskCachePresetKind::Endurance,
            DcHot::ToggleEncrypt => self.val_encrypt = !self.val_encrypt,
            DcHot::BtnRetryDrive => {
                let _ = self.manager.try_recover_disk_cache();
                self.live_stats = self.manager.disk_cache_stats(self.val_enabled);
            }
            DcHot::BtnSwitchEndurance => {
                self.val_preset = DiskCachePresetKind::Endurance;
                self.save_draft_settings(hwnd, false);
            }
            DcHot::ChartDay(_) => {}
            DcHot::BtnClear => {
                let title_w = to_wide(t("dcache.clear_confirm_title"));
                let body_w = to_wide(t("dcache.clear_confirm_body"));
                let ans = unsafe {
                    MessageBoxW(
                        hwnd,
                        body_w.as_ptr(),
                        title_w.as_ptr(),
                        MB_YESNO | MB_ICONQUESTION,
                    )
                };
                if ans == IDYES {
                    let _ = self.manager.clear_disk_cache_blocking();
                    self.live_stats = self.manager.disk_cache_stats(false);
                }
            }
            DcHot::BtnGuide => {
                shell_open(&velomount_disk_cache_guide_url(None));
            }
            DcHot::BtnCancel => unsafe {
                DestroyWindow(hwnd);
            },
            DcHot::BtnSave => {
                self.save_draft_settings(hwnd, true);
            }
        }
    }

    fn paint(&self, hwnd: isize) {
        let mut ps: PAINTSTRUCT = unsafe { zeroed() };
        let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
        if hdc == 0 {
            return;
        }
        let mut rc_client = RECT::default();
        unsafe {
            GetClientRect(hwnd, &mut rc_client);
        }
        let w = rc_client.right - rc_client.left;
        let h = rc_client.bottom - rc_client.top;
        let Some(cv) = FluentCanvas::new(hdc, w, h) else {
            unsafe {
                EndPaint(hwnd, &ps);
            }
            return;
        };

        let d = self.dpi;
        let p = &self.palette;
        let r_card = scale_dpi(8, d) as f32;

        cv.fill_rect(rc_client, p.bg_window);
        cv.draw_hline(0, w, 0, p.border_divider);

        // ─── Top Segmented 2-Tab Bar (`Settings` | `Efficiency Report`) ──
        cv.draw_card(self.rc_tab_bar(), scale_dpi(6, d) as f32, p.bg_card, p.border_card);
        let tab_items = [
            (
                DcTab::Settings,
                DcHot::TabSettings,
                self.rc_tab_settings(),
                ICON_SETTINGS,
                t("dcache.tab.settings"),
            ),
            (
                DcTab::Report,
                DcHot::TabReport,
                self.rc_tab_report(),
                ICON_INFO,
                t("dcache.tab.report"),
            ),
        ];
        for (tab, hot, rc_t, icon, label) in tab_items {
            let active = self.active_tab == tab;
            cv.draw_icon_text_button(
                rc_t,
                icon,
                label,
                if active {
                    ButtonStyle::Accent
                } else {
                    ButtonStyle::Ghost
                },
                self.hovered == Some(hot),
                self.pressed == Some(hot),
                true,
                &self.fonts,
                active,
                p,
                d,
            );
        }

        match self.active_tab {
            DcTab::Settings => self.paint_settings_tab(&cv, r_card),
            DcTab::Report => self.paint_report_tab(&cv, r_card),
        }

        // ─── Shared Footer Action Buttons ────────────────────────────────
        cv.draw_icon_text_button(
            self.rc_btn_clear(),
            ICON_DELETE,
            t("dcache.btn_clear"),
            ButtonStyle::DangerOutline,
            self.hovered == Some(DcHot::BtnClear),
            self.pressed == Some(DcHot::BtnClear),
            true,
            &self.fonts,
            false,
            p,
            d,
        );
        cv.draw_icon_text_button(
            self.rc_btn_guide(),
            ICON_HELP,
            t("dcache.btn_guide"),
            ButtonStyle::Secondary,
            self.hovered == Some(DcHot::BtnGuide),
            self.pressed == Some(DcHot::BtnGuide),
            true,
            &self.fonts,
            false,
            p,
            d,
        );
        cv.draw_button(
            self.rc_btn_cancel(),
            t("common.cancel"),
            ButtonStyle::Secondary,
            self.hovered == Some(DcHot::BtnCancel),
            self.pressed == Some(DcHot::BtnCancel),
            true,
            self.fonts.body,
            p,
            d,
        );
        let save_icon = if self.val_encrypt && self.val_enabled {
            ICON_SHIELD
        } else {
            ICON_HARD_DRIVE
        };
        cv.draw_icon_text_button(
            self.rc_btn_save(),
            save_icon,
            t("common.save"),
            ButtonStyle::Accent,
            self.hovered == Some(DcHot::BtnSave),
            self.pressed == Some(DcHot::BtnSave),
            true,
            &self.fonts,
            true,
            p,
            d,
        );

        cv.present_to(hdc);
        unsafe {
            EndPaint(hwnd, &ps);
        }
    }

    fn paint_settings_tab(&self, cv: &FluentCanvas, r_card: f32) {
        let d = self.dpi;
        let p = &self.palette;

        // ─── Card 1: Enable Toggle & Cache Folder ────────────────────────
        let c1 = self.rc_card_main();
        cv.draw_card(c1, r_card, p.bg_card, p.border_card);
        cv.draw_text(
            rect_dpi(34, 68, 496, 22, d),
            t("dcache.enable_title"),
            self.fonts.body_bold,
            p.text_primary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        cv.draw_text(
            rect_dpi(34, 90, 496, 20, d),
            t("dcache.enable_subtitle"),
            self.fonts.caption,
            p.text_secondary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        cv.draw_toggle_switch(
            self.rc_toggle_enabled(),
            self.val_enabled,
            self.hovered == Some(DcHot::ToggleEnabled),
            true,
            p,
            d,
        );
        cv.draw_hline(
            c1.left + scale_dpi(16, d),
            c1.right - scale_dpi(16, d),
            scale_dpi(122, d),
            p.border_divider,
        );

        let label_fg = if self.val_enabled {
            p.text_primary
        } else {
            p.text_muted
        };
        cv.draw_text(
            rect_dpi(34, 138, 114, 28, d),
            t("dcache.folder_label"),
            self.fonts.body,
            label_fg,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        cv.draw_textbox_chrome(
            self.rc_dir_box(),
            self.focused_edit == self.ed_dir,
            false,
            self.val_enabled,
            p,
            d,
        );
        cv.draw_icon_text_button(
            self.rc_btn_browse(),
            ICON_FOLDER_OPEN,
            t("common.browse"),
            ButtonStyle::Secondary,
            self.hovered == Some(DcHot::BtnBrowseDir),
            self.pressed == Some(DcHot::BtnBrowseDir),
            self.val_enabled,
            &self.fonts,
            false,
            p,
            d,
        );

        // ─── Card 2: Capacity, 3-Tier Preset & Encryption ────────────────
        let c2 = self.rc_card_policy();
        cv.draw_card(c2, r_card, p.bg_card, p.border_card);

        cv.draw_text(
            rect_dpi(34, 208, 114, 28, d),
            t("dcache.max_size_label"),
            self.fonts.body,
            label_fg,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        cv.draw_textbox_chrome(
            self.rc_max_gib_box(),
            self.focused_edit == self.ed_max_gib,
            false,
            self.val_enabled,
            p,
            d,
        );
        cv.draw_text(
            rect_dpi(230, 208, 34, 28, d),
            "GiB",
            self.fonts.caption,
            p.text_secondary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        cv.draw_text(
            rect_dpi(316, 208, 184, 28, d),
            t("dcache.min_free_label"),
            self.fonts.body,
            label_fg,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );
        cv.draw_textbox_chrome(
            self.rc_min_free_box(),
            self.focused_edit == self.ed_min_free,
            false,
            self.val_enabled,
            p,
            d,
        );
        cv.draw_text(
            rect_dpi(572, 208, 18, 28, d),
            "G",
            self.fonts.caption,
            p.text_secondary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        let cur_gib_val = get_control_text(self.ed_max_gib)
            .trim()
            .parse::<u64>()
            .unwrap_or(0);
        for (idx, &gib) in QUICK_GIB_PRESETS.iter().enumerate() {
            let chip_rc = self.rc_gib_chip(idx);
            let active = self.val_enabled && cur_gib_val == gib;
            let lbl = format!("{gib} GiB");
            cv.draw_button(
                chip_rc,
                &lbl,
                if active {
                    ButtonStyle::Accent
                } else {
                    ButtonStyle::Secondary
                },
                self.hovered == Some(DcHot::ChipGib(idx)),
                self.pressed == Some(DcHot::ChipGib(idx)),
                self.val_enabled,
                self.fonts.caption,
                p,
                d,
            );
        }

        cv.draw_hline(
            c2.left + scale_dpi(16, d),
            c2.right - scale_dpi(16, d),
            scale_dpi(276, d),
            p.border_divider,
        );

        cv.draw_text(
            rect_dpi(34, 286, 114, 28, d),
            t("dcache.preset_label"),
            self.fonts.body,
            label_fg,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        let presets = [
            (
                DiskCachePresetKind::Performance,
                DcHot::PresetPerf,
                t("dcache.preset.perf"),
            ),
            (
                DiskCachePresetKind::Balanced,
                DcHot::PresetBal,
                t("dcache.preset.balanced"),
            ),
            (
                DiskCachePresetKind::Endurance,
                DcHot::PresetEndur,
                t("dcache.preset.endurance"),
            ),
        ];
        for (idx, (kind, hot, label)) in presets.iter().enumerate() {
            let selected = self.val_enabled && self.val_preset == *kind;
            cv.draw_button(
                self.rc_preset_btn(idx),
                label,
                if selected {
                    ButtonStyle::Accent
                } else {
                    ButtonStyle::Secondary
                },
                self.hovered == Some(*hot),
                self.pressed == Some(*hot),
                self.val_enabled,
                if selected {
                    self.fonts.caption_bold
                } else {
                    self.fonts.caption
                },
                p,
                d,
            );
        }

        let preset_desc = match self.val_preset {
            DiskCachePresetKind::Performance => t("dcache.preset.perf_desc"),
            DiskCachePresetKind::Balanced => t("dcache.preset.balanced_desc"),
            DiskCachePresetKind::Endurance => t("dcache.preset.endurance_desc"),
        };
        cv.draw_text(
            rect_dpi(152, 320, 434, 18, d),
            preset_desc,
            self.fonts.caption,
            p.text_secondary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        cv.draw_hline(
            c2.left + scale_dpi(16, d),
            c2.right - scale_dpi(16, d),
            scale_dpi(344, d),
            p.border_divider,
        );

        let enc_hw_hint = if cpu_supports_aes_ni() {
            t("dcache.encrypt_hw_aes")
        } else {
            t("dcache.encrypt_sw_chacha")
        };
        cv.draw_text(
            rect_dpi(34, 352, 152, 24, d),
            t("dcache.encrypt_label"),
            self.fonts.body,
            label_fg,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        cv.draw_text(
            rect_dpi(190, 352, 346, 24, d),
            enc_hw_hint,
            self.fonts.caption,
            p.text_secondary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        cv.draw_toggle_switch(
            self.rc_toggle_encrypt(),
            self.val_encrypt,
            self.hovered == Some(DcHot::ToggleEncrypt),
            self.val_enabled,
            p,
            d,
        );

        // ─── Card 3: Compact Live Status + 1-Line Verdict ────────────────
        let c3 = self.rc_card_stats_compact();
        cv.draw_card(c3, r_card, p.bg_card_subtle, p.border_card);

        cv.draw_text(
            rect_dpi(34, 412, 126, 22, d),
            t("dcache.stats_title"),
            self.fonts.body_bold,
            p.text_primary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        if let Some(ref st) = self.live_stats {
            let (pill_text, pill_bg, pill_fg) = if !st.healthy {
                (t("dcache.status_degraded"), p.warning_soft_bg, p.warning_text)
            } else if st.free_space_paused {
                (t("dcache.status_low_space"), p.warning_soft_bg, p.warning_text)
            } else {
                (t("dcache.status_healthy"), p.success_soft_bg, p.success_text)
            };
            cv.draw_pill_badge(
                rect_dpi(162, 412, 166, 22, d),
                pill_text,
                pill_bg,
                pill_fg,
                self.fonts.caption_bold,
            );

            if !st.healthy {
                cv.draw_icon_text_button(
                    self.rc_btn_retry_or_report(),
                    ICON_SYNC,
                    t("dcache.btn_retry"),
                    ButtonStyle::Secondary,
                    self.hovered == Some(DcHot::BtnRetryDrive),
                    self.pressed == Some(DcHot::BtnRetryDrive),
                    true,
                    &self.fonts,
                    false,
                    p,
                    d,
                );
            } else {
                cv.draw_button(
                    self.rc_btn_retry_or_report(),
                    t("dcache.btn_open_report"),
                    ButtonStyle::Secondary,
                    self.hovered == Some(DcHot::BtnOpenReport),
                    self.pressed == Some(DcHot::BtnOpenReport),
                    true,
                    self.fonts.caption_bold,
                    p,
                    d,
                );
            }

            // 1-Line Verdict Strip
            let (v_title, v_desc, v_bg, v_border, v_fg) = verdict_presentation(Some(st), p);
            let strip_rc = rect_dpi(34, 442, 552, 26, d);
            cv.draw_card(strip_rc, scale_dpi(5, d) as f32, v_bg, v_border);
            let combined = format!("{v_title} — {v_desc}");
            cv.draw_text(
                rect_dpi(44, 442, 532, 26, d),
                &combined,
                self.fonts.caption_bold,
                v_fg,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );

            // Capacity bar
            let bar_rc = rect_dpi(34, 478, 394, 10, d);
            let bar_r = scale_dpi(5, d) as f32;
            cv.draw_card(bar_rc, bar_r, p.bg_input, p.border_divider);
            let frac = if st.max_bytes > 0 {
                ((st.used_bytes as f64) / (st.max_bytes as f64)).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let fill_w = (((bar_rc.right - bar_rc.left) as f64) * frac) as i32;
            if fill_w > 2 {
                let fill_col = if st.healthy { p.accent } else { p.warning };
                cv.draw_card(
                    rect(bar_rc.left, bar_rc.top, fill_w, bar_rc.bottom - bar_rc.top),
                    bar_r,
                    fill_col,
                    Color::rgba(0, 0, 0, 0),
                );
            }
            let used_s = format_human_bytes(st.used_bytes);
            let max_s = format_human_bytes(st.max_bytes);
            let cap_txt = format!("{used_s} / {max_s}");
            cv.draw_text(
                rect_dpi(436, 472, 150, 22, d),
                &cap_txt,
                self.fonts.caption_bold,
                p.text_primary,
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            );

            let hit_pct = format!("{:.1}%", st.hit_rate_percent());
            let read_s = format_human_bytes(st.bytes_read_from_ssd);
            let write_s = format_human_bytes(st.bytes_written_to_ssd);
            let summary = tf(
                "dcache.compact_summary",
                &[
                    ("hit_rate", hit_pct.as_str()),
                    ("read", read_s.as_str()),
                    ("written", write_s.as_str()),
                    ("cipher", st.cipher_name),
                ],
            );
            cv.draw_text(
                rect_dpi(34, 498, 552, 22, d),
                &summary,
                self.fonts.caption,
                p.text_secondary,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        } else {
            cv.draw_pill_badge(
                rect_dpi(162, 412, 92, 22, d),
                t("dcache.status_disabled"),
                p.btn_sec_bg,
                p.text_secondary,
                self.fonts.caption_bold,
            );
            cv.draw_text(
                rect_dpi(34, 456, 552, 42, d),
                t("dcache.stats_disabled_hint"),
                self.fonts.caption,
                p.text_secondary,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }
    }

    fn paint_report_tab(&self, cv: &FluentCanvas, r_card: f32) {
        let d = self.dpi;
        let p = &self.palette;
        let st_opt = self.live_stats.as_ref();

        // ─── Card 1: Prominent 1-Line Verdict Card ───────────────────────
        let v_rc = self.rc_rep_verdict_card();
        let (v_title, v_desc, v_bg, v_border, v_fg) = verdict_presentation(st_opt, p);
        cv.draw_card(v_rc, r_card, v_bg, v_border);

        let show_switch_btn =
            st_opt.is_some_and(|s| s.verdict() == DiskCacheVerdict::SuggestEndurance);
        let text_w = if show_switch_btn { 392 } else { 552 };
        cv.draw_text(
            rect_dpi(34, 68, text_w, 24, d),
            &v_title,
            self.fonts.body_bold,
            v_fg,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        cv.draw_text(
            rect_dpi(34, 96, text_w, 22, d),
            &v_desc,
            self.fonts.caption,
            p.text_secondary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        if show_switch_btn {
            cv.draw_button(
                self.rc_rep_switch_endurance(),
                t("dcache.btn_switch_endurance"),
                ButtonStyle::Accent,
                self.hovered == Some(DcHot::BtnSwitchEndurance),
                self.pressed == Some(DcHot::BtnSwitchEndurance),
                true,
                self.fonts.caption_bold,
                p,
                d,
            );
        }

        // ─── Card 2: 3-Color Stacked Bar (`L1 RAM | L2 SSD | Remote`) ────
        let d_rc = self.rc_rep_dist_card();
        cv.draw_card(d_rc, r_card, p.bg_card, p.border_card);
        cv.draw_text(
            rect_dpi(34, 152, 260, 20, d),
            t("dcache.rep.dist_title"),
            self.fonts.body_bold,
            p.text_primary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        let (l1_b, l2_b, rem_b, local_pct) = match st_opt {
            Some(st) => (
                st.l1_ram_read_bytes,
                st.bytes_read_from_ssd,
                st.remote_read_bytes,
                st.local_offload_percent(),
            ),
            None => (0, 0, 0, 0.0),
        };
        let total_read_b = l1_b.saturating_add(l2_b).saturating_add(rem_b);
        let offload_str = tf(
            "dcache.rep.local_offload",
            &[("pct", &format!("{local_pct:.1}%"))],
        );
        cv.draw_text(
            rect_dpi(320, 152, 266, 20, d),
            &offload_str,
            self.fonts.caption_bold,
            if local_pct >= 50.0 {
                p.success_text
            } else {
                p.text_secondary
            },
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
        );

        let bar_rc = rect_dpi(34, 178, 552, 14, d);
        let bar_r = scale_dpi(6, d) as f32;
        let rem_col = if p.is_dark {
            Color::rgb(96, 96, 102)
        } else {
            Color::rgb(198, 202, 208)
        };
        cv.draw_card(bar_rc, bar_r, p.bg_input, p.border_divider);
        if total_read_b > 0 {
            let full_w = (bar_rc.right - bar_rc.left).max(1) as f64;
            let w_l1 = ((l1_b as f64 / total_read_b as f64) * full_w).round() as i32;
            let w_l2 = ((l2_b as f64 / total_read_b as f64) * full_w).round() as i32;
            let total_w_i = bar_rc.right - bar_rc.left;
            let c_l1 = w_l1.clamp(0, total_w_i);
            let c_l2 = w_l2.clamp(0, total_w_i - c_l1);
            let c_rem = (total_w_i - c_l1 - c_l2).max(0);
            let h_bar = bar_rc.bottom - bar_rc.top;
            let none_border = Color::rgba(0, 0, 0, 0);
            if c_rem > 0 {
                cv.draw_card(
                    rect(bar_rc.left + c_l1 + c_l2, bar_rc.top, c_rem, h_bar),
                    bar_r,
                    rem_col,
                    none_border,
                );
            }
            if c_l2 > 0 {
                cv.draw_card(
                    rect(bar_rc.left + c_l1, bar_rc.top, c_l2, h_bar),
                    bar_r,
                    p.success,
                    none_border,
                );
            }
            if c_l1 > 0 {
                cv.draw_card(
                    rect(bar_rc.left, bar_rc.top, c_l1, h_bar),
                    bar_r,
                    p.accent,
                    none_border,
                );
            }
        }

        let pct_of = |v: u64| -> String {
            if total_read_b == 0 {
                String::from("0%")
            } else {
                format!("{:.0}%", (v as f64) * 100.0 / (total_read_b as f64))
            }
        };
        let legend_items = [
            (
                34,
                p.accent,
                tf(
                    "dcache.rep.leg_l1",
                    &[("pct", &pct_of(l1_b)), ("bytes", &format_human_bytes(l1_b))],
                ),
            ),
            (
                220,
                p.success,
                tf(
                    "dcache.rep.leg_l2",
                    &[("pct", &pct_of(l2_b)), ("bytes", &format_human_bytes(l2_b))],
                ),
            ),
            (
                408,
                rem_col,
                tf(
                    "dcache.rep.leg_remote",
                    &[("pct", &pct_of(rem_b)), ("bytes", &format_human_bytes(rem_b))],
                ),
            ),
        ];
        for (lx, col, txt) in legend_items {
            cv.fill_circle(
                scale_dpi(lx + 4, d) as f32,
                scale_dpi(208, d) as f32,
                scale_dpi(4, d) as f32,
                col,
            );
            cv.draw_text(
                rect_dpi(lx + 13, 198, 172, 20, d),
                &txt,
                self.fonts.caption,
                p.text_secondary,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // ─── Card 3: 4 Cumulative Benefit KPI Tiles ──────────────────────
        let (k1_val, k1_sub, k2_val, k2_sub, k3_val, k3_sub, k4_val, k4_sub) = match st_opt {
            Some(st) => (
                format_human_bytes(st.bytes_read_from_ssd),
                tf("dcache.rep.kpi_hits", &[("hits", &st.hits.to_string())]),
                format_saved_duration(st.estimated_time_saved_secs()),
                String::from(t("dcache.rep.kpi_time_sub")),
                format!("{:.2}x", st.read_to_write_ratio()),
                tf(
                    "dcache.rep.kpi_hitrate",
                    &[("pct", &format!("{:.1}%", st.hit_rate_percent()))],
                ),
                format_human_bytes(st.rejected_write_bytes),
                tf(
                    "dcache.rep.kpi_tbw",
                    &[("written", &format_human_bytes(st.bytes_written_to_ssd))],
                ),
            ),
            None => (
                String::from("0 B"),
                String::from("-"),
                String::from("0s"),
                String::from("-"),
                String::from("0.00x"),
                String::from("0.0%"),
                String::from("0 B"),
                String::from("-"),
            ),
        };
        let kpis = [
            (t("dcache.rep.kpi1_title"), k1_val, k1_sub, p.success_text),
            (t("dcache.rep.kpi2_title"), k2_val, k2_sub, p.accent_indicator),
            (t("dcache.rep.kpi3_title"), k3_val, k3_sub, p.text_primary),
            (t("dcache.rep.kpi4_title"), k4_val, k4_sub, p.text_primary),
        ];
        for (idx, (title, big_val, sub, val_col)) in kpis.iter().enumerate() {
            let krc = self.rc_rep_kpi_card(idx);
            cv.draw_card(krc, r_card, p.bg_card, p.border_card);
            let lx = 18 + (idx as i32) * 148 + 12;
            cv.draw_text(
                rect_dpi(lx, 244, 118, 16, d),
                title,
                self.fonts.caption,
                p.text_secondary,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            cv.draw_text(
                rect_dpi(lx, 262, 118, 24, d),
                big_val,
                self.fonts.section,
                *val_col,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
            cv.draw_text(
                rect_dpi(lx, 288, 118, 16, d),
                sub,
                self.fonts.caption,
                p.text_muted,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        }

        // ─── Card 4: 14-Day Interactive Bar Chart ────────────────────────
        let ch_rc = self.rc_rep_chart_card();
        cv.draw_card(ch_rc, r_card, p.bg_card, p.border_card);

        let hovered_day_idx = match self.hovered {
            Some(DcHot::ChartDay(i)) => Some(i),
            _ => None,
        };
        let write_bar_col = if p.is_dark {
            Color::rgb(218, 165, 68)
        } else {
            Color::rgb(198, 128, 22)
        };

        let header_left = if let (Some(st), Some(hidx)) = (st_opt, hovered_day_idx) {
            if let Some(b) = st.daily_history.get(hidx) {
                let (mo, dy) = epoch_day_to_month_day(b.epoch_day);
                let date_s = format!("{mo:02}/{dy:02}");
                tf(
                    "dcache.rep.chart_hover",
                    &[
                        ("date", date_s.as_str()),
                        ("saved", &format_human_bytes(b.l2_ssd_read_bytes)),
                        ("written", &format_human_bytes(b.ssd_written_bytes)),
                        ("pct", &format!("{:.0}%", b.l2_hit_rate_percent())),
                    ],
                )
            } else {
                String::from(t("dcache.rep.chart_title"))
            }
        } else {
            String::from(t("dcache.rep.chart_title"))
        };
        cv.draw_text(
            rect_dpi(34, 330, 390, 22, d),
            &header_left,
            self.fonts.body_bold,
            p.text_primary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // Chart Legend (top-right)
        cv.fill_circle(
            scale_dpi(436, d) as f32,
            scale_dpi(341, d) as f32,
            scale_dpi(4, d) as f32,
            p.success,
        );
        cv.draw_text(
            rect_dpi(444, 331, 68, 20, d),
            t("dcache.rep.chart_leg_saved"),
            self.fonts.caption,
            p.text_secondary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        cv.fill_circle(
            scale_dpi(516, d) as f32,
            scale_dpi(341, d) as f32,
            scale_dpi(4, d) as f32,
            write_bar_col,
        );
        cv.draw_text(
            rect_dpi(524, 331, 68, 20, d),
            t("dcache.rep.chart_leg_written"),
            self.fonts.caption,
            p.text_secondary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        let plot = self.rc_chart_plot();
        let plot_h = (plot.bottom - plot.top).max(20);
        let max_val = st_opt
            .map(|st| {
                st.daily_history
                    .iter()
                    .map(|b| b.l2_ssd_read_bytes.max(b.ssd_written_bytes))
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0);
        let scale_max = max_val.max(1024 * 1024); // >= 1 MiB axis ceiling

        // Horizontal gridlines & Y-axis labels (100%, 50%, 0%)
        for (step, frac) in [(0, 1.0f64), (1, 0.5), (2, 0.0)] {
            let gy = plot.top + ((1.0 - frac) * (plot_h as f64)).round() as i32;
            cv.draw_hline(plot.left, plot.right, gy, p.border_divider);
            let y_lbl = if step == 2 {
                String::from("0")
            } else {
                format_human_bytes(((scale_max as f64) * frac) as u64)
            };
            cv.draw_text(
                rect(
                    scale_dpi(22, d),
                    gy - scale_dpi(8, d),
                    scale_dpi(46, d),
                    scale_dpi(16, d),
                ),
                &y_lbl,
                self.fonts.caption,
                p.text_muted,
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE,
            );
        }

        if let Some(st) = st_opt {
            let count = st.daily_history.len();
            let bar_r = scale_dpi(2, d) as f32;
            let none_border = Color::rgba(0, 0, 0, 0);
            for (idx, b) in st.daily_history.iter().enumerate() {
                let col_rc = self.rc_chart_day_col(idx, count);
                if hovered_day_idx == Some(idx) {
                    cv.draw_card(
                        rect(
                            col_rc.left + scale_dpi(1, d),
                            plot.top,
                            (col_rc.right - col_rc.left - scale_dpi(2, d)).max(4),
                            plot_h,
                        ),
                        scale_dpi(4, d) as f32,
                        p.bg_card_hover,
                        none_border,
                    );
                }

                let col_w = (col_rc.right - col_rc.left).max(8);
                let gap = scale_dpi(2, d).max(1);
                let bar_w = ((col_w - scale_dpi(10, d) - gap) / 2).clamp(scale_dpi(4, d), scale_dpi(12, d));
                let pair_w = bar_w * 2 + gap;
                let bx0 = col_rc.left + (col_w - pair_w) / 2;

                if b.l2_ssd_read_bytes > 0 {
                    let bh = (((b.l2_ssd_read_bytes as f64) / (scale_max as f64)) * (plot_h as f64))
                        .round() as i32;
                    let bh = bh.clamp(scale_dpi(3, d), plot_h);
                    cv.draw_card(
                        rect(bx0, plot.bottom - bh, bar_w, bh),
                        bar_r,
                        p.success,
                        none_border,
                    );
                }
                if b.ssd_written_bytes > 0 {
                    let bh = (((b.ssd_written_bytes as f64) / (scale_max as f64)) * (plot_h as f64))
                        .round() as i32;
                    let bh = bh.clamp(scale_dpi(3, d), plot_h);
                    cv.draw_card(
                        rect(bx0 + bar_w + gap, plot.bottom - bh, bar_w, bh),
                        bar_r,
                        write_bar_col,
                        none_border,
                    );
                }

                // Show alternating dates + always show today (last column)
                if idx + 1 == count || idx % 2 == 0 {
                    let (mo, dy) = epoch_day_to_month_day(b.epoch_day);
                    let dlbl = format!("{mo}/{dy}");
                    cv.draw_text(
                        rect(
                            col_rc.left - scale_dpi(4, d),
                            plot.bottom + scale_dpi(4, d),
                            col_w + scale_dpi(8, d),
                            scale_dpi(18, d),
                        ),
                        &dlbl,
                        self.fonts.caption,
                        if idx + 1 == count {
                            p.text_primary
                        } else {
                            p.text_muted
                        },
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                }
            }

            if max_val == 0 {
                cv.draw_text(
                    plot,
                    t("dcache.rep.chart_empty"),
                    self.fonts.caption,
                    p.text_muted,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                );
            }
        } else {
            cv.draw_text(
                plot,
                t("dcache.stats_disabled_hint"),
                self.fonts.caption,
                p.text_muted,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
        }
    }
}

unsafe extern "system" fn disk_cache_wnd_proc(
    hwnd: isize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    catch_wndproc("disk_cache_wnd_proc", || {
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut DiskCacheWndState;

        match msg {
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                if !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    st.paint(hwnd);
                }
                0
            }
            WM_CTLCOLOREDIT => {
                if !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    let hdc = w_param as isize;
                    unsafe {
                        if st.val_enabled {
                            SetBkColor(hdc, st.palette.bg_input.to_colorref());
                            SetTextColor(hdc, st.palette.text_primary.to_colorref());
                            return st.brushes.input_bg;
                        } else {
                            SetBkColor(hdc, st.palette.bg_input_disabled.to_colorref());
                            SetTextColor(hdc, st.palette.text_muted.to_colorref());
                            return st.brushes.input_disabled_bg;
                        }
                    }
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_CTLCOLORSTATIC => {
                if !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    let hdc = w_param as isize;
                    unsafe {
                        SetBkColor(hdc, st.palette.bg_input_disabled.to_colorref());
                        SetTextColor(hdc, st.palette.text_muted.to_colorref());
                    }
                    return st.brushes.input_disabled_bg;
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_COMMAND => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let notify = ((w_param >> 16) & 0xFFFF) as u16;
                    if notify == EN_SETFOCUS || notify == EN_KILLFOCUS {
                        st.focused_edit = unsafe { GetFocus() };
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                }
                0
            }
            WM_TIMER => {
                if !ptr.is_null() && w_param == TIMER_STATS_POLL {
                    let st = unsafe { &mut *ptr };
                    let next = st.manager.disk_cache_stats(false);
                    if next != st.live_stats {
                        st.live_stats = next;
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                }
                0
            }
            WM_SETTINGCHANGE => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let next_p = FluentPalette::from_system();
                    if next_p.is_dark != st.palette.is_dark {
                        st.palette = next_p;
                        st.brushes = FluentBrushes::new(&st.palette);
                        apply_win11_window_theme(hwnd, &st.palette);
                        unsafe {
                            for eh in [st.ed_dir, st.ed_max_gib, st.ed_min_free] {
                                if eh != 0 {
                                    InvalidateRect(eh, core::ptr::null(), 1);
                                }
                            }
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                }
                0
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
                    let x = (l_param as i16) as i32;
                    let y = ((l_param >> 16) as i16) as i32;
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
                    if st.hovered.is_some() {
                        st.hovered = None;
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                }
                0
            }
            WM_SETCURSOR => {
                if !ptr.is_null() && ((l_param & 0xFFFF) as u32) == 1 {
                    let st = unsafe { &*ptr };
                    let cur = match st.hovered {
                        Some(DcHot::ChartDay(_)) | None => IDC_ARROW,
                        Some(_) => IDC_HAND,
                    };
                    unsafe {
                        SetCursor(LoadCursorW(0, cur));
                    }
                    return 1;
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_LBUTTONDOWN => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let x = (l_param as i16) as i32;
                    let y = ((l_param >> 16) as i16) as i32;
                    st.pressed = st.hit_test(x, y);
                    if st.pressed.is_some() {
                        unsafe {
                            SetCapture(hwnd);
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                }
                0
            }
            WM_LBUTTONUP => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let x = (l_param as i16) as i32;
                    let y = ((l_param >> 16) as i16) as i32;
                    let was_pressed = st.pressed.take();
                    unsafe {
                        ReleaseCapture();
                    }
                    let now_hit = st.hit_test(x, y);
                    if let Some(spot) = was_pressed {
                        if Some(spot) == now_hit {
                            st.handle_click(hwnd, spot);
                        }
                    }
                    if unsafe { IsWindow(hwnd) } != 0 {
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                }
                0
            }
            WM_CAPTURECHANGED => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    if st.pressed.take().is_some() {
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                }
                0
            }
            WM_KEYDOWN => {
                if w_param == VK_ESCAPE {
                    unsafe {
                        DestroyWindow(hwnd);
                    }
                    return 0;
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_ACTIVATE => {
                if !ptr.is_null() {
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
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
                unsafe {
                    KillTimer(hwnd, TIMER_STATS_POLL);
                }
                DCACHE_HWND
                    .compare_exchange(hwnd, 0, Ordering::AcqRel, Ordering::Acquire)
                    .ok();
                if !ptr.is_null() {
                    unsafe {
                        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                        drop(Box::from_raw(ptr));
                    }
                }
                trim_working_set();
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
        }
    })
}
