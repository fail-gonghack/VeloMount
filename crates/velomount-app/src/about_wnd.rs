// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Windows 11 Native Fluent `About` window displaying version info, live WinFsp runtime status,
//! memory footprint, and the mandatory WinFsp GPLv3 FLOSS Special Exception copyright notice.

use core::mem::{size_of, zeroed};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::Mutex;

use velomount_core::{check_latest_github_release, winfsp_dl, ReleaseCheckResult};

use crate::fluent_ui::{
    apply_win11_window_theme, measure_singleline_text_px, pt_in_rect, rect, rect_dpi, ButtonStyle,
    FluentBrushes, FluentCanvas, FluentFonts, FluentPalette, FluentTooltipPopup,
};
use crate::i18n::{t, tf};
use crate::win32_ui::{
    catch_wndproc, current_working_set_mib, scale_dpi, shell_open, to_wide, trim_working_set,
    AdjustWindowRectEx, BeginPaint, CreateWindowExW, DefWindowProcW, DestroyWindow, EndPaint,
    GetClientRect, GetDpiForSystem, GetDpiForWindow, GetModuleHandleW, GetSystemMetrics,
    GetWindowLongPtrW, InvalidateRect, IsWindow, KillTimer, LoadCursorW, MessageBoxW, PostMessageW,
    RegisterClassExW, SendMessageW, SetBkColor, SetCursor, SetForegroundWindow, SetTextColor,
    SetTimer, SetWindowLongPtrW, SetWindowTextW, ShowWindow, TrackMouseEvent, UpdateWindow,
    DT_END_ELLIPSIS, DT_LEFT, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, ES_AUTOVSCROLL,
    ES_MULTILINE, ES_READONLY, GWLP_USERDATA, IDC_ARROW, IDC_HAND, IDYES, MB_ICONINFORMATION,
    MB_ICONWARNING, MB_OK, MB_YESNO, PAINTSTRUCT, RECT, SW_SHOW, TME_LEAVE, TRACKMOUSEEVENT,
    WM_ACTIVATE, WM_APP_UPDATE_CHECK_DONE, WM_CLOSE, WM_COMMAND, WM_CTLCOLORSTATIC, WM_ERASEBKGND,
    WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSELEAVE, WM_MOUSEMOVE, WM_NCDESTROY, WM_PAINT,
    WM_SETCURSOR, WM_SETFONT, WM_SETTINGCHANGE, WM_TIMER, WNDCLASSEXW, WS_CAPTION, WS_CHILD,
    WS_CLIPCHILDREN, WS_EX_DLGMODALFRAME, WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
};

/// Exact mandatory copyright notice required by the WinFsp FLOSS Special Exception.
pub const WINFSP_FLOSS_NOTICE: &str =
    "WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos (https://github.com/winfsp/winfsp)";

pub const VELOMOUNT_GITHUB_REPO_SLUG: &str = "fail-gonghack/VeloMount";
pub const VELOMOUNT_REPO_URL: &str = "https://github.com/fail-gonghack/VeloMount";
pub const VELOMOUNT_FEEDBACK_URL: &str =
    "https://github.com/fail-gonghack/VeloMount/issues/new/choose";
pub const VELOMOUNT_FILE_LOCK_GUIDE_EN_URL: &str =
    "https://github.com/fail-gonghack/VeloMount/blob/main/docs/shared-file-locking.md";
pub const VELOMOUNT_FILE_LOCK_GUIDE_KO_URL: &str =
    "https://github.com/fail-gonghack/VeloMount/blob/main/docs/shared-file-locking.ko.md";
pub const VELOMOUNT_DISK_CACHE_GUIDE_EN_URL: &str =
    "https://github.com/fail-gonghack/VeloMount/blob/main/docs/ssd-block-cache.md";
pub const VELOMOUNT_DISK_CACHE_GUIDE_KO_URL: &str =
    "https://github.com/fail-gonghack/VeloMount/blob/main/docs/ssd-block-cache.ko.md";
pub const WINFSP_REPO_URL: &str = "https://github.com/winfsp/winfsp";

/// Returns the localized GitHub user guide URL for shared file locking and conflict recovery.
pub fn velomount_file_lock_guide_url(anchor: Option<&str>) -> String {
    let base = match crate::i18n::current_locale_code() {
        "ko" => VELOMOUNT_FILE_LOCK_GUIDE_KO_URL,
        _ => VELOMOUNT_FILE_LOCK_GUIDE_EN_URL,
    };
    match anchor {
        Some(a) if !a.is_empty() => format!("{base}#{a}"),
        _ => String::from(base),
    }
}

/// Returns the localized GitHub user guide URL for the persistent SSD block cache.
pub fn velomount_disk_cache_guide_url(anchor: Option<&str>) -> String {
    let base = match crate::i18n::current_locale_code() {
        "ko" => VELOMOUNT_DISK_CACHE_GUIDE_KO_URL,
        _ => VELOMOUNT_DISK_CACHE_GUIDE_EN_URL,
    };
    match anchor {
        Some(a) if !a.is_empty() => format!("{base}#{a}"),
        _ => String::from(base),
    }
}

const ABOUT_CLASS_NAME: &str = "VeloMountAboutWnd";
const IDC_EDIT_FLOSS_NOTICE: usize = 2003;

const CLIENT_W: i32 = 520;
const CLIENT_H: i32 = 340;

static CLASS_REGISTERED: AtomicBool = AtomicBool::new(false);
static ABOUT_HWND: AtomicIsize = AtomicIsize::new(0);
static UPDATE_CHECK_RESULT: Mutex<Option<Result<ReleaseCheckResult, String>>> = Mutex::new(None);

#[derive(Clone, Copy, PartialEq, Eq)]
enum AboutHot {
    CheckUpdate,
    VeloMountGithub,
    SendFeedback,
    WinFspGithub,
    CloseOk,
}

struct AboutState {
    dpi: u32,
    palette: FluentPalette,
    fonts: FluentFonts,
    brushes: FluentBrushes,
    notice_edit_hwnd: isize,
    hovered: Option<AboutHot>,
    pressed: Option<AboutHot>,
    tracking_mouse: bool,
    checking_update: bool,
    hovering_winfsp_line: bool,
    tip_popup: FluentTooltipPopup,
}

const TIMER_ABOUT_TIP: usize = 31;

fn current_winfsp_status_line() -> (bool, String) {
    match winfsp_dl::winfsp_api() {
        Ok(api) => {
            let path_s = api.dll_path().display().to_string();
            match api.runtime_version() {
                Ok((maj, min)) => (
                    true,
                    tf(
                        "about.winfsp_loaded_ver",
                        &[
                            ("maj", &maj.to_string()),
                            ("min", &min.to_string()),
                            ("path", &path_s),
                        ],
                    ),
                ),
                Err(_) => (true, tf("about.winfsp_loaded", &[("path", &path_s)])),
            }
        }
        Err(_) => (false, String::from(t("about.winfsp_missing"))),
    }
}

/// Returns the active `About` window `HWND` (`0` if not currently open).
pub fn about_window_hwnd() -> isize {
    let h = ABOUT_HWND.load(Ordering::Acquire);
    if h != 0 && unsafe { IsWindow(h) } != 0 {
        h
    } else {
        0
    }
}

/// Returns the `HWND` of the `About` window's FLOSS copyright control (for automated verification).
pub fn about_floss_notice_control_hwnd() -> isize {
    let hwnd = about_window_hwnd();
    if hwnd == 0 {
        return 0;
    }
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const AboutState;
    if ptr.is_null() {
        0
    } else {
        unsafe { (*ptr).notice_edit_hwnd }
    }
}

pub fn show_about_window(parent_hwnd: isize, app_icon: isize) -> isize {
    let existing = about_window_hwnd();
    if existing != 0 {
        unsafe {
            ShowWindow(existing, SW_SHOW);
            SetForegroundWindow(existing);
        }
        return existing;
    }

    let h_inst = unsafe { GetModuleHandleW(core::ptr::null()) };
    let cls_w = to_wide(ABOUT_CLASS_NAME);

    if !CLASS_REGISTERED.swap(true, Ordering::SeqCst) {
        let wc = WNDCLASSEXW {
            cb_size: size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfn_wnd_proc: Some(about_wnd_proc),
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
        let d = if parent_hwnd != 0 {
            GetDpiForWindow(parent_hwnd)
        } else {
            GetDpiForSystem()
        };
        if d == 0 { 96 } else { d }
    };

    let win_style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    let ex_style = WS_EX_DLGMODALFRAME;
    let mut frame = rect(0, 0, scale_dpi(CLIENT_W, dpi), scale_dpi(CLIENT_H, dpi));
    unsafe {
        AdjustWindowRectEx(&mut frame, win_style, 0, ex_style);
    }
    let w = frame.right - frame.left;
    let h = frame.bottom - frame.top;
    let screen_w = unsafe { GetSystemMetrics(0) };
    let screen_h = unsafe { GetSystemMetrics(1) };
    let x = ((screen_w - w) / 2).max(40);
    let y = ((screen_h - h) / 2).max(40);

    let title_w = to_wide(t("about.window_title"));
    let hwnd = unsafe {
        CreateWindowExW(
            ex_style,
            cls_w.as_ptr(),
            title_w.as_ptr(),
            win_style,
            x,
            y,
            w,
            h,
            parent_hwnd,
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
    let fonts = FluentFonts::new(dpi);
    let brushes = FluentBrushes::new(&palette);

    let notice_text = format!(
        "{WINFSP_FLOSS_NOTICE}\r\nThis application dynamically links to WinFsp at runtime under the WinFsp FLOSS Special Exception."
    );
    let edit_cls = to_wide("EDIT");
    let notice_w = to_wide(&notice_text);
    let notice_rc = rect_dpi(30, 222, 460, 48, dpi);
    let notice_edit_hwnd = unsafe {
        CreateWindowExW(
            0,
            edit_cls.as_ptr(),
            notice_w.as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL,
            notice_rc.left,
            notice_rc.top,
            notice_rc.right - notice_rc.left,
            notice_rc.bottom - notice_rc.top,
            hwnd,
            IDC_EDIT_FLOSS_NOTICE as isize,
            h_inst,
            core::ptr::null_mut(),
        )
    };
    if notice_edit_hwnd != 0 {
        unsafe {
            SendMessageW(notice_edit_hwnd, WM_SETFONT, fonts.caption as usize, 1);
        }
    }

    let state_ptr = Box::into_raw(Box::new(AboutState {
        dpi,
        palette,
        fonts,
        brushes,
        notice_edit_hwnd,
        hovered: None,
        pressed: None,
        tracking_mouse: false,
        checking_update: false,
        hovering_winfsp_line: false,
        tip_popup: FluentTooltipPopup::new(),
    }));
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
        ABOUT_HWND.store(hwnd, Ordering::Release);
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
    }
    hwnd
}

pub fn close_about_if_open() {
    let h = about_window_hwnd();
    if h != 0 {
        unsafe {
            DestroyWindow(h);
        }
    }
}

pub fn refresh_about_if_open() {
    let h = about_window_hwnd();
    if h != 0 {
        let ptr = unsafe { GetWindowLongPtrW(h, GWLP_USERDATA) } as *mut AboutState;
        if !ptr.is_null() {
            let st = unsafe { &mut *ptr };
            if st.fonts.refresh_if_locale_changed(st.dpi) && st.notice_edit_hwnd != 0 {
                unsafe {
                    SendMessageW(st.notice_edit_hwnd, WM_SETFONT, st.fonts.caption as usize, 1);
                }
            }
        }
        let title_w = to_wide(t("about.window_title"));
        unsafe {
            SetWindowTextW(h, title_w.as_ptr());
            InvalidateRect(h, core::ptr::null(), 0);
        }
    }
}

impl AboutState {
    fn btn_check_update_rc(&self) -> RECT {
        rect_dpi(368, 23, 122, 26, self.dpi)
    }

    fn btn_velomount_rc(&self) -> RECT {
        rect_dpi(18, 292, 134, 34, self.dpi)
    }

    fn btn_feedback_rc(&self) -> RECT {
        rect_dpi(158, 292, 118, 34, self.dpi)
    }

    fn btn_github_rc(&self) -> RECT {
        rect_dpi(282, 292, 116, 34, self.dpi)
    }

    fn btn_close_rc(&self) -> RECT {
        rect_dpi(406, 292, 96, 34, self.dpi)
    }

    fn hit_test(&self, x: i32, y: i32) -> Option<AboutHot> {
        if !self.checking_update && pt_in_rect(self.btn_check_update_rc(), x, y) {
            Some(AboutHot::CheckUpdate)
        } else if pt_in_rect(self.btn_velomount_rc(), x, y) {
            Some(AboutHot::VeloMountGithub)
        } else if pt_in_rect(self.btn_feedback_rc(), x, y) {
            Some(AboutHot::SendFeedback)
        } else if pt_in_rect(self.btn_github_rc(), x, y) {
            Some(AboutHot::WinFspGithub)
        } else if pt_in_rect(self.btn_close_rc(), x, y) {
            Some(AboutHot::CloseOk)
        } else {
            None
        }
    }

    fn paint_to_canvas(&self, cv: &FluentCanvas) {
        let p = &self.palette;
        let d = self.dpi;
        let r_card = scale_dpi(8, d) as f32;

        cv.fill_rect(rect(0, 0, cv.width, cv.height), p.bg_window);
        cv.draw_hline(0, cv.width, 0, p.border_divider);

        // 1. Hero App Identity Card
        cv.draw_card(rect_dpi(18, 16, 484, 72, d), r_card, p.bg_card, p.border_card);
        cv.draw_brand_badge(scale_dpi(32, d), scale_dpi(31, d), scale_dpi(42, d), false);
        cv.draw_text(
            rect_dpi(86, 25, 160, 24, d),
            concat!("VeloMount v", env!("CARGO_PKG_VERSION")),
            self.fonts.hero,
            p.text_primary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );
        cv.draw_pill_badge(
            rect_dpi(248, 26, 86, 22, d),
            "Apache-2.0",
            p.bg_nav_selected,
            p.accent_indicator,
            self.fonts.caption_bold,
        );
        cv.draw_button(
            self.btn_check_update_rc(),
            if self.checking_update {
                t("about.btn_checking_update")
            } else {
                t("about.btn_check_update")
            },
            ButtonStyle::Secondary,
            self.hovered == Some(AboutHot::CheckUpdate),
            self.pressed == Some(AboutHot::CheckUpdate),
            !self.checking_update,
            self.fonts.caption_bold,
            p,
            d,
        );
        cv.draw_text(
            rect_dpi(86, 53, 404, 20, d),
            t("about.subtitle"),
            self.fonts.body,
            p.text_secondary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        // 2. Runtime & Architecture Info Card
        cv.draw_card(rect_dpi(18, 98, 484, 86, d), r_card, p.bg_card, p.border_card);
        let (wf_ok, wf_text) = current_winfsp_status_line();
        cv.fill_circle(
            scale_dpi(36, d) as f32,
            scale_dpi(118, d) as f32,
            scale_dpi(4, d) as f32,
            if wf_ok { p.success } else { p.warning },
        );
        cv.draw_text(
            rect_dpi(48, 108, 438, 20, d),
            &wf_text,
            self.fonts.body_bold,
            p.text_primary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );
        let mib_s = format!("{:.1}", current_working_set_mib());
        let engine_info = tf("about.engine_info", &[("mib", &mib_s)]);
        cv.draw_text(
            rect_dpi(32, 134, 456, 40, d),
            &engine_info,
            self.fonts.caption,
            p.text_secondary,
            DT_LEFT | DT_WORDBREAK,
        );

        // 3. Mandatory WinFsp FLOSS Special Exception Card
        cv.draw_card(
            rect_dpi(18, 194, 484, 84, d),
            r_card,
            p.bg_card_subtle,
            p.border_card,
        );
        cv.draw_text(
            rect_dpi(30, 201, 460, 18, d),
            t("about.floss_header"),
            self.fonts.caption_bold,
            p.text_secondary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE,
        );

        // 4. Footer Buttons
        cv.draw_button(
            self.btn_velomount_rc(),
            t("about.btn_velomount_github"),
            ButtonStyle::Secondary,
            self.hovered == Some(AboutHot::VeloMountGithub),
            self.pressed == Some(AboutHot::VeloMountGithub),
            true,
            self.fonts.body,
            p,
            d,
        );
        cv.draw_button(
            self.btn_feedback_rc(),
            t("about.btn_feedback"),
            ButtonStyle::Secondary,
            self.hovered == Some(AboutHot::SendFeedback),
            self.pressed == Some(AboutHot::SendFeedback),
            true,
            self.fonts.body,
            p,
            d,
        );
        cv.draw_button(
            self.btn_github_rc(),
            t("about.btn_github"),
            ButtonStyle::Secondary,
            self.hovered == Some(AboutHot::WinFspGithub),
            self.pressed == Some(AboutHot::WinFspGithub),
            true,
            self.fonts.body,
            p,
            d,
        );
        cv.draw_button(
            self.btn_close_rc(),
            t("common.ok"),
            ButtonStyle::Accent,
            self.hovered == Some(AboutHot::CloseOk),
            self.pressed == Some(AboutHot::CloseOk),
            true,
            self.fonts.body_bold,
            p,
            d,
        );
    }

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
            self.paint_to_canvas(&cv);
            cv.present_to(hdc);
        }
        unsafe {
            EndPaint(hwnd, &ps);
        }
    }
}

unsafe extern "system" fn about_wnd_proc(
    hwnd: isize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    catch_wndproc("about_wnd_proc", || {
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut AboutState;
        match msg {
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                if !ptr.is_null() {
                    unsafe { &*ptr }.paint(hwnd);
                    return 0;
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_CTLCOLORSTATIC => {
                if !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    let hdc = w_param as isize;
                    unsafe {
                        SetBkColor(hdc, st.palette.bg_card_subtle.to_colorref());
                        SetTextColor(hdc, st.palette.text_secondary.to_colorref());
                    }
                    return st.brushes.card_subtle_bg;
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_SETTINGCHANGE => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    st.palette = FluentPalette::from_system();
                    st.brushes = FluentBrushes::new(&st.palette);
                    apply_win11_window_theme(hwnd, &st.palette);
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                }
                0
            }
            WM_SETCURSOR => {
                if !ptr.is_null() && (l_param & 0xFFFF) == 1 {
                    let st = unsafe { &*ptr };
                    if st.hovered.is_some() {
                        unsafe {
                            SetCursor(LoadCursorW(0, IDC_HAND));
                        }
                        return 1;
                    }
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_ACTIVATE => {
                if !ptr.is_null() && (w_param & 0xFFFF) == 0 {
                    let st = unsafe { &mut *ptr };
                    st.hovering_winfsp_line = false;
                    unsafe {
                        KillTimer(hwnd, TIMER_ABOUT_TIP);
                    }
                    st.tip_popup.hide();
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_TIMER => {
                if !ptr.is_null() && w_param == TIMER_ABOUT_TIP {
                    unsafe {
                        KillTimer(hwnd, TIMER_ABOUT_TIP);
                    }
                    let st = unsafe { &mut *ptr };
                    if st.hovering_winfsp_line {
                        let (_, wf_text) = current_winfsp_status_line();
                        let wf_rc = rect_dpi(48, 108, 438, 20, st.dpi);
                        if measure_singleline_text_px(&wf_text, st.fonts.body_bold)
                            > (wf_rc.right - wf_rc.left)
                        {
                            st.tip_popup.show(
                                hwnd,
                                wf_rc,
                                &wf_text,
                                st.fonts.body,
                                &st.palette,
                                st.dpi,
                            );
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
                    let x = (l_param & 0xFFFF) as i16 as i32;
                    let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                    let wf_rc = rect_dpi(48, 108, 438, 20, st.dpi);
                    let on_wf = pt_in_rect(wf_rc, x, y);
                    if on_wf != st.hovering_winfsp_line {
                        st.hovering_winfsp_line = on_wf;
                        if on_wf {
                            unsafe {
                                SetTimer(hwnd, TIMER_ABOUT_TIP, 280, core::ptr::null());
                            }
                        } else {
                            unsafe {
                                KillTimer(hwnd, TIMER_ABOUT_TIP);
                            }
                            st.tip_popup.hide();
                        }
                    }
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
                    st.hovering_winfsp_line = false;
                    unsafe {
                        KillTimer(hwnd, TIMER_ABOUT_TIP);
                    }
                    st.tip_popup.hide();
                    if st.hovered.take().is_some() {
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
                    st.pressed = st.hit_test(x, y);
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
                    let hit = st.hit_test(x, y);
                    let was = st.pressed.take();
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                    if let Some(target) = hit.filter(|_| hit == was) {
                        match target {
                            AboutHot::CheckUpdate => {
                                if !st.checking_update {
                                    st.checking_update = true;
                                    st.hovered = None;
                                    unsafe {
                                        InvalidateRect(hwnd, core::ptr::null(), 0);
                                    }
                                    let _ = std::thread::Builder::new()
                                        .name(String::from("velomount-update-check"))
                                        .spawn(move || {
                                            let res = check_latest_github_release(
                                                VELOMOUNT_GITHUB_REPO_SLUG,
                                                env!("CARGO_PKG_VERSION"),
                                            );
                                            if let Ok(mut g) = UPDATE_CHECK_RESULT.lock() {
                                                *g = Some(res);
                                            }
                                            let target_h = about_window_hwnd();
                                            if target_h != 0 {
                                                unsafe {
                                                    let _ = PostMessageW(
                                                        target_h,
                                                        WM_APP_UPDATE_CHECK_DONE,
                                                        0,
                                                        0,
                                                    );
                                                }
                                            }
                                        });
                                }
                            }
                            AboutHot::VeloMountGithub => shell_open(VELOMOUNT_REPO_URL),
                            AboutHot::SendFeedback => shell_open(VELOMOUNT_FEEDBACK_URL),
                            AboutHot::WinFspGithub => shell_open(WINFSP_REPO_URL),
                            AboutHot::CloseOk => unsafe {
                                DestroyWindow(hwnd);
                            },
                        }
                    }
                }
                0
            }
            WM_APP_UPDATE_CHECK_DONE => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    st.checking_update = false;
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                    let outcome = UPDATE_CHECK_RESULT
                        .lock()
                        .ok()
                        .and_then(|mut g| g.take());
                    if let Some(res) = outcome {
                        let title_w = to_wide(t("about.update_title"));
                        match res {
                            Ok(info) if info.update_available => {
                                let body_w = to_wide(&tf(
                                    "about.update_available",
                                    &[
                                        ("latest", &info.latest_version),
                                        ("current", &info.current_version),
                                    ],
                                ));
                                let ans = unsafe {
                                    MessageBoxW(
                                        hwnd,
                                        body_w.as_ptr(),
                                        title_w.as_ptr(),
                                        MB_YESNO | MB_ICONINFORMATION,
                                    )
                                };
                                if ans == IDYES {
                                    shell_open(&info.release_url);
                                }
                            }
                            Ok(info) => {
                                let body_w = to_wide(&tf(
                                    "about.update_latest",
                                    &[("current", &info.current_version)],
                                ));
                                unsafe {
                                    MessageBoxW(
                                        hwnd,
                                        body_w.as_ptr(),
                                        title_w.as_ptr(),
                                        MB_OK | MB_ICONINFORMATION,
                                    );
                                }
                            }
                            Err(err) => {
                                let body_w =
                                    to_wide(&tf("about.update_failed", &[("error", &err)]));
                                unsafe {
                                    MessageBoxW(
                                        hwnd,
                                        body_w.as_ptr(),
                                        title_w.as_ptr(),
                                        MB_OK | MB_ICONWARNING,
                                    );
                                }
                            }
                        }
                    }
                }
                0
            }
            WM_COMMAND => {
                let id = w_param & 0xFFFF;
                // Escape (IDCANCEL = 2) or Enter (IDOK = 1)
                if id == 1 || id == 2 {
                    unsafe {
                        DestroyWindow(hwnd);
                    }
                    return 0;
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
                ABOUT_HWND.store(0, Ordering::Release);
                unsafe {
                    KillTimer(hwnd, TIMER_ABOUT_TIP);
                }
                let raw = unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) } as *mut AboutState;
                if !raw.is_null() {
                    unsafe {
                        drop(Box::from_raw(raw));
                    }
                }
                trim_working_set();
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{current_preference, set_language_preference};

    #[test]
    fn file_lock_guide_url_follows_active_locale_and_anchor() {
        let _guard = crate::i18n::test_ui_locale_lock();
        let prev = current_preference();

        set_language_preference("ko");
        assert_eq!(
            velomount_file_lock_guide_url(None),
            VELOMOUNT_FILE_LOCK_GUIDE_KO_URL
        );
        assert_eq!(
            velomount_file_lock_guide_url(Some("conflict-backup")),
            format!("{VELOMOUNT_FILE_LOCK_GUIDE_KO_URL}#conflict-backup")
        );

        set_language_preference("en");
        assert_eq!(
            velomount_file_lock_guide_url(None),
            VELOMOUNT_FILE_LOCK_GUIDE_EN_URL
        );
        assert_eq!(
            velomount_file_lock_guide_url(Some("locked-readonly")),
            format!("{VELOMOUNT_FILE_LOCK_GUIDE_EN_URL}#locked-readonly")
        );
        assert_eq!(
            velomount_disk_cache_guide_url(Some("external-ssd")),
            format!("{VELOMOUNT_DISK_CACHE_GUIDE_EN_URL}#external-ssd")
        );

        set_language_preference("ko");
        assert_eq!(
            velomount_disk_cache_guide_url(None),
            VELOMOUNT_DISK_CACHE_GUIDE_KO_URL
        );

        set_language_preference(&prev);
    }

    #[test]
    fn about_canvas_renders_elided_winfsp_status_and_preserves_floss_notice() {
        let _guard = crate::i18n::test_ui_locale_lock();
        let prev = current_preference();
        set_language_preference("ko");

        assert!(
            WINFSP_FLOSS_NOTICE.contains("WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos (https://github.com/winfsp/winfsp)"),
            "Mandatory WinFsp FLOSS Special Exception notice must remain intact"
        );

        let palette = FluentPalette::dark();
        let st = AboutState {
            dpi: 96,
            palette,
            fonts: FluentFonts::new(96),
            brushes: FluentBrushes::new(&palette),
            notice_edit_hwnd: 0,
            hovered: None,
            pressed: None,
            tracking_mouse: false,
            checking_update: false,
            hovering_winfsp_line: false,
            tip_popup: FluentTooltipPopup::new(),
        };
        let cv = FluentCanvas::new(0, 520, 340).expect("about offscreen canvas");
        st.paint_to_canvas(&cv);
        cv.draw_text(
            rect_dpi(30, 222, 460, 52, 96),
            WINFSP_FLOSS_NOTICE,
            st.fonts.caption,
            st.palette.text_secondary,
            DT_LEFT | DT_WORDBREAK,
        );

        if let Ok(dir_str) = std::env::var("VELOMOUNT_VERIFY_UI_DIR") {
            let dir = std::path::PathBuf::from(dir_str);
            let _ = std::fs::create_dir_all(&dir);
            let _ = cv.save_rounded_window_png(
                &dir.join("about_elided_dark.png"),
                8.0,
                crate::fluent_ui::Color::rgb(64, 64, 64),
            );
        }

        set_language_preference(&prev);
    }
}
