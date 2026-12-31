// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! On-demand Windows 11 Fluent `Activity & Error Log` viewer window (`ActivityLogWindow`).
//!
//! Displays the bounded in-memory ring buffer (`<= 200` recent mount, upload, lock, and error
//! events — zero disk log files, zero secrets) with 1-click `All` vs `Warnings & Errors`
//! filtering, hover tooltips for long error messages, clipboard export, and `DestroyWindow`
//! + working-set trim on close.

use core::mem::{size_of, zeroed};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::fluent_ui::{
    apply_win11_window_theme, compute_scrollbar_thumb_rect, measure_singleline_text_px, pt_in_rect,
    rect, rect_dpi, ButtonStyle, FluentCanvas, FluentFonts, FluentPalette, FluentTooltipPopup,
    ICON_COPY, ICON_DELETE,
};
use crate::i18n::{t, tf};
use crate::manager::{ActivityLevel, ActivityLogEntry, MountManager};
use crate::win32_ui::{
    catch_wndproc, copy_text_to_clipboard, scale_dpi, to_wide, trim_working_set,
    AdjustWindowRectEx, BeginPaint, CreateWindowExW, DefWindowProcW, DestroyWindow, EndPaint,
    GetClientRect, GetDpiForSystem, GetDpiForWindow, GetKeyState, GetModuleHandleW,
    GetSystemMetrics, GetWindowLongPtrW, InvalidateRect, IsWindow, KillTimer, LoadCursorW,
    RegisterClassExW, ReleaseCapture, SetCapture, SetCursor, SetFocus, SetForegroundWindow,
    SetTimer, SetWindowLongPtrW, SetWindowTextW, ShowWindow, TrackMouseEvent, UpdateWindow,
    DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, GWLP_USERDATA,
    IDC_ARROW, IDC_HAND, PAINTSTRUCT, RECT, SW_RESTORE, SW_SHOW, TME_LEAVE, TRACKMOUSEEVENT,
    VK_CONTROL, VK_DOWN, VK_END, VK_ESCAPE, VK_HOME, VK_NEXT, VK_PRIOR, VK_UP, WM_ACTIVATE,
    WM_CAPTURECHANGED, WM_CLOSE, WM_COMMAND, WM_ERASEBKGND, WM_KEYDOWN, WM_LBUTTONDOWN,
    WM_LBUTTONUP, WM_MOUSELEAVE, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NCDESTROY, WM_PAINT, WM_SETCURSOR,
    WM_SETTINGCHANGE, WM_TIMER, WNDCLASSEXW, WS_CAPTION, WS_CLIPCHILDREN, WS_MINIMIZEBOX,
    WS_OVERLAPPED, WS_SYSMENU,
};

const ALOG_CLASS_NAME: &str = "VeloMountActivityLogWnd";
const CLIENT_W: i32 = 680;
const CLIENT_H: i32 = 438;
const ROW_H_LOGICAL: i32 = 34;

const TIMER_ALOG_SYNC: usize = 51;
const TIMER_ALOG_TIP: usize = 52;
const VK_C: usize = 0x43;

static CLASS_REGISTERED: AtomicBool = AtomicBool::new(false);
static ALOG_HWND: AtomicIsize = AtomicIsize::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogHot {
    FilterAll,
    FilterIssues,
    ScrollThumb,
    ScrollTrack,
    BtnCopy,
    BtnClear,
    BtnClose,
}

struct ActivityLogState {
    dpi: u32,
    palette: FluentPalette,
    fonts: FluentFonts,
    manager: Arc<MountManager>,

    entries: Vec<ActivityLogEntry>,
    last_seq: u64,
    issues_only: bool,
    scroll_y: i32,
    dragging_scroll: Option<i32>,

    hovered: Option<LogHot>,
    pressed: Option<LogHot>,
    tracking_mouse: bool,

    tip_row_idx: Option<usize>,
    tip_anchor: RECT,
    tip_text: String,
    tip_popup: FluentTooltipPopup,

    copied_until: Option<Instant>,
}

pub fn activity_log_window_hwnd() -> isize {
    let h = ALOG_HWND.load(Ordering::Acquire);
    if h != 0 && unsafe { IsWindow(h) } != 0 {
        h
    } else {
        0
    }
}

pub fn close_activity_log_if_open() {
    let h = activity_log_window_hwnd();
    if h != 0 {
        unsafe {
            DestroyWindow(h);
        }
    }
}

pub fn refresh_activity_log_if_open() {
    let h = activity_log_window_hwnd();
    if h != 0 {
        let ptr = unsafe { GetWindowLongPtrW(h, GWLP_USERDATA) } as *mut ActivityLogState;
        if !ptr.is_null() {
            let st = unsafe { &mut *ptr };
            st.fonts.refresh_if_locale_changed(st.dpi);
        }
        let title_w = to_wide(t("alog.title"));
        unsafe {
            SetWindowTextW(h, title_w.as_ptr());
            InvalidateRect(h, core::ptr::null(), 0);
        }
    }
}

pub fn show_activity_log_window(
    manager: Arc<MountManager>,
    owner_hwnd: isize,
    app_icon: isize,
) -> isize {
    let existing = activity_log_window_hwnd();
    if existing != 0 {
        unsafe {
            ShowWindow(existing, SW_RESTORE);
            ShowWindow(existing, SW_SHOW);
            SetForegroundWindow(existing);
        }
        return existing;
    }

    let h_inst = unsafe { GetModuleHandleW(core::ptr::null()) };
    let cls_w = to_wide(ALOG_CLASS_NAME);
    if !CLASS_REGISTERED.swap(true, Ordering::SeqCst) {
        let wc = WNDCLASSEXW {
            cb_size: size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfn_wnd_proc: Some(activity_log_wnd_proc),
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

    let title_w = to_wide(t("alog.title"));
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
    let fonts = FluentFonts::new(dpi);

    let entries = manager.activity_log_snapshot();
    let last_seq = manager.activity_log_latest_seq();
    let state = Box::new(ActivityLogState {
        dpi,
        palette,
        fonts,
        manager,
        entries,
        last_seq,
        issues_only: false,
        scroll_y: 0,
        dragging_scroll: None,
        hovered: None,
        pressed: None,
        tracking_mouse: false,
        tip_row_idx: None,
        tip_anchor: RECT::default(),
        tip_text: String::new(),
        tip_popup: FluentTooltipPopup::new(),
        copied_until: None,
    });

    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, Box::into_raw(state) as isize);
        SetTimer(hwnd, TIMER_ALOG_SYNC, 900, core::ptr::null());
        ALOG_HWND.store(hwnd, Ordering::Release);
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        SetForegroundWindow(hwnd);
        SetFocus(hwnd);
    }
    hwnd
}

pub fn format_entries_for_clipboard(entries: &[&ActivityLogEntry]) -> String {
    let mut out = String::with_capacity(entries.len() * 80);
    for e in entries {
        let lvl = match e.level {
            ActivityLevel::Success => "OK",
            ActivityLevel::Info => "INFO",
            ActivityLevel::Warning => "WARN",
            ActivityLevel::Error => "ERROR",
        };
        out.push_str(&format!(
            "[{}] [{lvl:<5}] [{}] {}\n",
            e.time_full, e.source, e.message
        ));
    }
    out
}

impl ActivityLogState {
    fn filtered_entries(&self) -> Vec<&ActivityLogEntry> {
        self.entries
            .iter()
            .filter(|e| {
                !self.issues_only
                    || matches!(e.level, ActivityLevel::Warning | ActivityLevel::Error)
            })
            .collect()
    }

    fn issue_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| matches!(e.level, ActivityLevel::Warning | ActivityLevel::Error))
            .count()
    }

    fn rc_filter_all(&self) -> RECT {
        rect_dpi(18, 14, 122, 28, self.dpi)
    }

    fn rc_filter_issues(&self) -> RECT {
        rect_dpi(146, 14, 154, 28, self.dpi)
    }

    fn rc_list_card(&self) -> RECT {
        rect_dpi(18, 50, 644, 330, self.dpi)
    }

    fn rc_list_viewport(&self) -> RECT {
        let card = self.rc_list_card();
        let pad = scale_dpi(4, self.dpi);
        let sb_res = if self.max_scroll_px() > 0 {
            scale_dpi(11, self.dpi)
        } else {
            0
        };
        rect(
            card.left + pad,
            card.top + pad,
            (card.right - card.left - pad * 2 - sb_res).max(30),
            (card.bottom - card.top - pad * 2).max(20),
        )
    }

    fn rc_scroll_track(&self) -> RECT {
        let card = self.rc_list_card();
        let pad = scale_dpi(4, self.dpi);
        RECT {
            left: card.right - pad - scale_dpi(8, self.dpi),
            top: card.top + pad + scale_dpi(2, self.dpi),
            right: card.right - pad,
            bottom: (card.bottom - pad - scale_dpi(2, self.dpi)).max(card.top + scale_dpi(24, self.dpi)),
        }
    }

    fn rc_btn_copy(&self) -> RECT {
        rect_dpi(318, 392, 134, 32, self.dpi)
    }

    fn rc_btn_clear(&self) -> RECT {
        rect_dpi(460, 392, 108, 32, self.dpi)
    }

    fn rc_btn_close(&self) -> RECT {
        rect_dpi(576, 392, 86, 32, self.dpi)
    }

    fn row_height_px(&self) -> i32 {
        scale_dpi(ROW_H_LOGICAL, self.dpi).max(26)
    }

    fn content_height_px(&self) -> i32 {
        (self.filtered_entries().len() as i32) * self.row_height_px()
    }

    fn view_height_px(&self) -> i32 {
        let card = self.rc_list_card();
        (card.bottom - card.top - scale_dpi(8, self.dpi)).max(1)
    }

    fn max_scroll_px(&self) -> i32 {
        (self.content_height_px() - self.view_height_px()).max(0)
    }

    fn clamp_scroll(&mut self) {
        self.scroll_y = self.scroll_y.clamp(0, self.max_scroll_px());
    }

    fn dismiss_tip(&mut self, hwnd: isize) {
        if hwnd != 0 {
            unsafe {
                KillTimer(hwnd, TIMER_ALOG_TIP);
            }
        }
        self.tip_row_idx = None;
        self.tip_popup.hide();
    }

    fn hit_test(&self, x: i32, y: i32) -> Option<LogHot> {
        if pt_in_rect(self.rc_filter_all(), x, y) {
            return Some(LogHot::FilterAll);
        }
        if pt_in_rect(self.rc_filter_issues(), x, y) {
            return Some(LogHot::FilterIssues);
        }
        if !self.filtered_entries().is_empty() && pt_in_rect(self.rc_btn_copy(), x, y) {
            return Some(LogHot::BtnCopy);
        }
        if !self.entries.is_empty() && pt_in_rect(self.rc_btn_clear(), x, y) {
            return Some(LogHot::BtnClear);
        }
        if pt_in_rect(self.rc_btn_close(), x, y) {
            return Some(LogHot::BtnClose);
        }
        if self.max_scroll_px() > 0 {
            let track = self.rc_scroll_track();
            if let Some(thumb) = compute_scrollbar_thumb_rect(
                track,
                self.content_height_px(),
                self.view_height_px(),
                self.scroll_y,
                scale_dpi(26, self.dpi),
            ) {
                if pt_in_rect(thumb, x, y) {
                    return Some(LogHot::ScrollThumb);
                }
                if pt_in_rect(track, x, y) {
                    return Some(LogHot::ScrollTrack);
                }
            }
        }
        None
    }

    fn update_row_tooltip(&mut self, hwnd: isize, x: i32, y: i32) {
        let vp = self.rc_list_viewport();
        if !pt_in_rect(vp, x, y) {
            self.dismiss_tip(hwnd);
            return;
        }
        let filtered = self.filtered_entries();
        let rh = self.row_height_px();
        let rel_y = y - vp.top + self.scroll_y;
        if rel_y < 0 {
            self.dismiss_tip(hwnd);
            return;
        }
        let idx = (rel_y / rh) as usize;
        let Some(entry) = filtered.get(idx) else {
            self.dismiss_tip(hwnd);
            return;
        };

        let d = self.dpi;
        let msg_w = (vp.right - (vp.left + scale_dpi(216, d)) - scale_dpi(8, d)).max(40);
        let src_w = scale_dpi(114, d);
        let msg_overflow = measure_singleline_text_px(&entry.message, self.fonts.body) > msg_w;
        let src_overflow =
            measure_singleline_text_px(&entry.source, self.fonts.caption_bold) > src_w;

        if !msg_overflow && !src_overflow {
            self.dismiss_tip(hwnd);
            return;
        }
        if self.tip_row_idx == Some(idx) {
            return;
        }
        let row_top = vp.top + (idx as i32) * rh - self.scroll_y;
        let tip_text = format!("[{}] {} — {}", entry.time_hms, entry.source, entry.message);
        self.tip_row_idx = Some(idx);
        self.tip_anchor = rect(
            vp.left + scale_dpi(16, d),
            row_top,
            vp.right - vp.left - scale_dpi(24, d),
            rh,
        );
        self.tip_text = tip_text;
        if hwnd != 0 {
            unsafe {
                SetTimer(hwnd, TIMER_ALOG_TIP, 280, core::ptr::null());
            }
        }
    }

    fn paint_to_canvas(&self, cv: &FluentCanvas) {
        let p = &self.palette;
        let d = self.dpi;
        cv.fill_rect(rect(0, 0, cv.width, cv.height), p.bg_window);
        cv.draw_hline(0, cv.width, 0, p.border_divider);

        // 1. Top Filter Bar & Privacy Guarantee Note
        let all_lbl = tf(
            "alog.filter_all",
            &[("count", &self.entries.len().to_string())],
        );
        let iss_lbl = tf(
            "alog.filter_issues",
            &[("count", &self.issue_count().to_string())],
        );
        cv.draw_button(
            self.rc_filter_all(),
            &all_lbl,
            if !self.issues_only {
                ButtonStyle::Accent
            } else {
                ButtonStyle::Secondary
            },
            self.hovered == Some(LogHot::FilterAll),
            self.pressed == Some(LogHot::FilterAll),
            true,
            self.fonts.caption_bold,
            p,
            d,
        );
        cv.draw_button(
            self.rc_filter_issues(),
            &iss_lbl,
            if self.issues_only {
                ButtonStyle::Accent
            } else {
                ButtonStyle::Secondary
            },
            self.hovered == Some(LogHot::FilterIssues),
            self.pressed == Some(LogHot::FilterIssues),
            true,
            self.fonts.caption_bold,
            p,
            d,
        );
        cv.draw_text(
            rect_dpi(308, 14, 352, 28, d),
            t("alog.privacy_note"),
            self.fonts.caption,
            p.text_muted,
            DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        // 2. Main Log List Card
        let card = self.rc_list_card();
        cv.draw_card(card, scale_dpi(8, d) as f32, p.bg_card, p.border_card);

        let filtered = self.filtered_entries();
        if filtered.is_empty() {
            let empty_msg = if self.issues_only {
                t("alog.empty_issues")
            } else {
                t("alog.empty_all")
            };
            cv.draw_text(
                rect(
                    card.left + scale_dpi(24, d),
                    card.top + scale_dpi(142, d),
                    card.right - card.left - scale_dpi(48, d),
                    scale_dpi(36, d),
                ),
                empty_msg,
                self.fonts.body,
                p.text_secondary,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
        } else {
            let vp = self.rc_list_viewport();
            let saved = cv.set_clip_rect(vp);
            let rh = self.row_height_px();

            for (idx, entry) in filtered.iter().enumerate() {
                let ry = vp.top + (idx as i32) * rh - self.scroll_y;
                if ry + rh < vp.top || ry > vp.bottom {
                    continue;
                }
                if idx > 0 {
                    cv.draw_hline(
                        vp.left + scale_dpi(8, d),
                        vp.right - scale_dpi(8, d),
                        ry,
                        p.border_divider,
                    );
                }

                let (dot_col, msg_col, badge_bg, badge_fg) = match entry.level {
                    ActivityLevel::Success => (
                        p.success,
                        p.text_primary,
                        p.bg_card_subtle,
                        p.text_secondary,
                    ),
                    ActivityLevel::Info => (
                        p.accent_indicator,
                        p.text_primary,
                        p.bg_card_subtle,
                        p.text_secondary,
                    ),
                    ActivityLevel::Warning => (
                        p.warning,
                        p.warning_text,
                        p.warning_soft_bg,
                        p.warning_text,
                    ),
                    ActivityLevel::Error => (
                        p.danger,
                        p.danger_text,
                        p.danger_soft_bg,
                        p.danger_text,
                    ),
                };

                cv.fill_circle(
                    (vp.left + scale_dpi(14, d)) as f32,
                    (ry + rh / 2) as f32,
                    scale_dpi(3, d).max(3) as f32,
                    dot_col,
                );
                cv.draw_text(
                    rect(vp.left + scale_dpi(26, d), ry, scale_dpi(58, d), rh),
                    &entry.time_hms,
                    self.fonts.caption,
                    p.text_muted,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE,
                );

                let badge_rc = rect(
                    vp.left + scale_dpi(88, d),
                    ry + (rh - scale_dpi(20, d)) / 2,
                    scale_dpi(120, d),
                    scale_dpi(20, d),
                );
                cv.fill_round_rect_f(
                    badge_rc.left as f32,
                    badge_rc.top as f32,
                    (badge_rc.right - badge_rc.left) as f32,
                    (badge_rc.bottom - badge_rc.top) as f32,
                    scale_dpi(4, d) as f32,
                    badge_bg,
                );
                cv.draw_text(
                    rect(
                        badge_rc.left + scale_dpi(6, d),
                        badge_rc.top,
                        (badge_rc.right - badge_rc.left - scale_dpi(12, d)).max(16),
                        badge_rc.bottom - badge_rc.top,
                    ),
                    &entry.source,
                    self.fonts.caption_bold,
                    badge_fg,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );

                let msg_left = vp.left + scale_dpi(216, d);
                cv.draw_text(
                    rect(
                        msg_left,
                        ry,
                        (vp.right - msg_left - scale_dpi(8, d)).max(30),
                        rh,
                    ),
                    &entry.message,
                    self.fonts.body,
                    msg_col,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            }

            cv.reset_clip(saved);

            if self.max_scroll_px() > 0 {
                let track = self.rc_scroll_track();
                if let Some(thumb) = compute_scrollbar_thumb_rect(
                    track,
                    self.content_height_px(),
                    self.view_height_px(),
                    self.scroll_y,
                    scale_dpi(26, d),
                ) {
                    let sb_hot = self.dragging_scroll.is_some()
                        || matches!(self.hovered, Some(LogHot::ScrollThumb | LogHot::ScrollTrack));
                    cv.draw_scrollbar(track, thumb, sb_hot, p, d);
                }
            }
        }

        // 3. Footer Actions & Clipboard Toast
        if self
            .copied_until
            .is_some_and(|until| Instant::now() < until)
        {
            cv.draw_text(
                rect_dpi(20, 392, 286, 32, d),
                t("alog.copied_toast"),
                self.fonts.body_bold,
                p.success_text,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
        }

        cv.draw_icon_text_button(
            self.rc_btn_copy(),
            ICON_COPY,
            t("alog.btn_copy"),
            ButtonStyle::Secondary,
            self.hovered == Some(LogHot::BtnCopy),
            self.pressed == Some(LogHot::BtnCopy),
            !filtered.is_empty(),
            &self.fonts,
            false,
            p,
            d,
        );
        cv.draw_icon_text_button(
            self.rc_btn_clear(),
            ICON_DELETE,
            t("alog.btn_clear"),
            ButtonStyle::DangerOutline,
            self.hovered == Some(LogHot::BtnClear),
            self.pressed == Some(LogHot::BtnClear),
            !self.entries.is_empty(),
            &self.fonts,
            false,
            p,
            d,
        );
        cv.draw_button(
            self.rc_btn_close(),
            t("common.ok"),
            ButtonStyle::Accent,
            self.hovered == Some(LogHot::BtnClose),
            self.pressed == Some(LogHot::BtnClose),
            true,
            self.fonts.body_bold,
            p,
            d,
        );
    }

    fn copy_filtered_to_clipboard(&mut self, hwnd: isize) {
        let filtered = self.filtered_entries();
        if filtered.is_empty() {
            return;
        }
        let text = format_entries_for_clipboard(&filtered);
        if copy_text_to_clipboard(hwnd, &text) {
            self.copied_until = Some(Instant::now() + Duration::from_secs(3));
            unsafe {
                InvalidateRect(hwnd, core::ptr::null(), 0);
            }
        }
    }
}

unsafe extern "system" fn activity_log_wnd_proc(
    hwnd: isize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    catch_wndproc("activity_log_wnd_proc", || {
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut ActivityLogState;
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
                            st.paint_to_canvas(&cv);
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
            WM_SETTINGCHANGE => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    st.dismiss_tip(hwnd);
                    st.palette = FluentPalette::from_system();
                    apply_win11_window_theme(hwnd, &st.palette);
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                }
                0
            }
            WM_ACTIVATE => {
                if !ptr.is_null() && (w_param & 0xFFFF) == 0 {
                    unsafe { &mut *ptr }.dismiss_tip(hwnd);
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_TIMER => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    if w_param == TIMER_ALOG_SYNC {
                        let mut repaint = false;
                        if st
                            .copied_until
                            .is_some_and(|until| Instant::now() >= until)
                        {
                            st.copied_until = None;
                            repaint = true;
                        }
                        let cur_seq = st.manager.activity_log_latest_seq();
                        if cur_seq != st.last_seq {
                            st.last_seq = cur_seq;
                            st.entries = st.manager.activity_log_snapshot();
                            st.clamp_scroll();
                            repaint = true;
                        }
                        if repaint {
                            unsafe {
                                InvalidateRect(hwnd, core::ptr::null(), 0);
                            }
                        }
                    } else if w_param == TIMER_ALOG_TIP {
                        unsafe {
                            KillTimer(hwnd, TIMER_ALOG_TIP);
                        }
                        if st.tip_row_idx.is_some() && !st.tip_text.is_empty() {
                            st.tip_popup.show(
                                hwnd,
                                st.tip_anchor,
                                &st.tip_text,
                                st.fonts.body,
                                &st.palette,
                                st.dpi,
                            );
                        }
                    }
                }
                0
            }
            WM_SETCURSOR => {
                if !ptr.is_null() && (l_param & 0xFFFF) == 1 {
                    let st = unsafe { &*ptr };
                    if let Some(hot) = st.hovered {
                        let cur = match hot {
                            LogHot::ScrollThumb | LogHot::ScrollTrack => IDC_ARROW,
                            _ => IDC_HAND,
                        };
                        unsafe {
                            SetCursor(LoadCursorW(0, cur));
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

                    if let Some(grab_dy) = st.dragging_scroll {
                        let track = st.rc_scroll_track();
                        let max_s = st.max_scroll_px();
                        if let Some(thumb) = compute_scrollbar_thumb_rect(
                            track,
                            st.content_height_px(),
                            st.view_height_px(),
                            st.scroll_y,
                            scale_dpi(26, st.dpi),
                        ) {
                            let avail = ((track.bottom - track.top) - (thumb.bottom - thumb.top)).max(1);
                            let rel = (y - grab_dy - track.top).clamp(0, avail);
                            let next = ((rel as i64 * max_s as i64) / (avail as i64)) as i32;
                            if next != st.scroll_y {
                                st.scroll_y = next.clamp(0, max_s);
                                unsafe {
                                    InvalidateRect(hwnd, core::ptr::null(), 0);
                                }
                            }
                        }
                        return 0;
                    }

                    st.update_row_tooltip(hwnd, x, y);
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
                    st.dismiss_tip(hwnd);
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
                    st.dismiss_tip(hwnd);
                    let delta = ((w_param >> 16) & 0xFFFF) as i16 as i32;
                    let step = st.row_height_px() * 2;
                    let next = (st.scroll_y - (delta / 120) * step).clamp(0, st.max_scroll_px());
                    if next != st.scroll_y {
                        st.scroll_y = next;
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
                    if st.dragging_scroll.take().is_some() {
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
                    st.dismiss_tip(hwnd);
                    let x = (l_param & 0xFFFF) as i16 as i32;
                    let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                    let hit = st.hit_test(x, y);
                    st.pressed = hit;
                    match hit {
                        Some(LogHot::ScrollThumb) => {
                            let track = st.rc_scroll_track();
                            if let Some(thumb) = compute_scrollbar_thumb_rect(
                                track,
                                st.content_height_px(),
                                st.view_height_px(),
                                st.scroll_y,
                                scale_dpi(26, st.dpi),
                            ) {
                                st.dragging_scroll = Some(y - thumb.top);
                                unsafe {
                                    SetCapture(hwnd);
                                }
                            }
                        }
                        Some(LogHot::ScrollTrack) => {
                            let track = st.rc_scroll_track();
                            if let Some(thumb) = compute_scrollbar_thumb_rect(
                                track,
                                st.content_height_px(),
                                st.view_height_px(),
                                st.scroll_y,
                                scale_dpi(26, st.dpi),
                            ) {
                                let page = (st.view_height_px() - st.row_height_px()).max(32);
                                st.scroll_y = if y < thumb.top {
                                    st.scroll_y - page
                                } else {
                                    st.scroll_y + page
                                }
                                .clamp(0, st.max_scroll_px());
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
            WM_LBUTTONUP => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    if st.dragging_scroll.take().is_some() {
                        st.pressed = None;
                        unsafe {
                            ReleaseCapture();
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                        return 0;
                    }
                    let x = (l_param & 0xFFFF) as i16 as i32;
                    let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                    let hit = st.hit_test(x, y);
                    let was = st.pressed.take();
                    if let Some(action) = hit.filter(|_| hit == was) {
                        match action {
                            LogHot::FilterAll => {
                                if st.issues_only {
                                    st.issues_only = false;
                                    st.scroll_y = 0;
                                }
                            }
                            LogHot::FilterIssues => {
                                if !st.issues_only {
                                    st.issues_only = true;
                                    st.scroll_y = 0;
                                }
                            }
                            LogHot::BtnCopy => {
                                st.copy_filtered_to_clipboard(hwnd);
                            }
                            LogHot::BtnClear => {
                                st.manager.clear_activity_log();
                                st.entries.clear();
                                st.last_seq = st.manager.activity_log_latest_seq();
                                st.scroll_y = 0;
                            }
                            LogHot::BtnClose => {
                                unsafe {
                                    DestroyWindow(hwnd);
                                }
                                return 0;
                            }
                            LogHot::ScrollThumb | LogHot::ScrollTrack => {}
                        }
                    }
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                }
                0
            }
            WM_KEYDOWN => {
                if !ptr.is_null() {
                    let st = unsafe { &mut *ptr };
                    let ctrl = (unsafe { GetKeyState(VK_CONTROL) } as u16 & 0x8000) != 0;
                    if ctrl && w_param == VK_C {
                        st.copy_filtered_to_clipboard(hwnd);
                        return 0;
                    }
                    let max_s = st.max_scroll_px();
                    let rh = st.row_height_px();
                    let page = (st.view_height_px() - rh).max(rh);
                    match w_param {
                        VK_ESCAPE => {
                            unsafe {
                                DestroyWindow(hwnd);
                            }
                            return 0;
                        }
                        VK_UP => st.scroll_y = (st.scroll_y - rh).clamp(0, max_s),
                        VK_DOWN => st.scroll_y = (st.scroll_y + rh).clamp(0, max_s),
                        VK_PRIOR => st.scroll_y = (st.scroll_y - page).clamp(0, max_s),
                        VK_NEXT => st.scroll_y = (st.scroll_y + page).clamp(0, max_s),
                        VK_HOME => st.scroll_y = 0,
                        VK_END => st.scroll_y = max_s,
                        _ => return unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
                    }
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                    return 0;
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            WM_COMMAND => {
                let id = w_param & 0xFFFF;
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
                ALOG_HWND.store(0, Ordering::Release);
                unsafe {
                    KillTimer(hwnd, TIMER_ALOG_SYNC);
                    KillTimer(hwnd, TIMER_ALOG_TIP);
                }
                let raw =
                    unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0) } as *mut ActivityLogState;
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
    use crate::config::AppConfig;
    use crate::fluent_ui::Color;

    #[test]
    fn activity_log_canvas_renders_entries_filters_and_formats_clipboard_text() {
        let _guard = crate::i18n::test_ui_locale_lock();
        let prev = crate::i18n::current_preference();
        crate::i18n::set_language_preference("ko");

        let mgr = MountManager::new(AppConfig::default());
        mgr.record_activity(
            ActivityLevel::Success,
            "시놀로지 NAS",
            "Z:\\ 드라이브 연결 완료 (SFTP)",
        );
        mgr.record_activity(
            ActivityLevel::Success,
            "Nextcloud",
            "업로드 완료: /Projects/render_final.mp4 (148.4 MB)",
        );
        mgr.record_activity(
            ActivityLevel::Warning,
            "Nextcloud",
            "budget.xlsx 동시 편집 충돌 감지 — budget (conflict - PC - 20261226).xlsx 사본으로 안전 보관됨",
        );
        mgr.record_activity(
            ActivityLevel::Error,
            "백업 S3",
            "백그라운드 업로드 실패 (/Archive/db.tar.zst): 원격 서버 연결 시간 초과",
        );

        let entries = mgr.activity_log_snapshot();
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].level, ActivityLevel::Error, "newest entry must appear first");

        let st = ActivityLogState {
            dpi: 96,
            palette: FluentPalette::dark(),
            fonts: FluentFonts::new(96),
            manager: mgr,
            entries,
            last_seq: 4,
            issues_only: false,
            scroll_y: 0,
            dragging_scroll: None,
            hovered: Some(LogHot::BtnCopy),
            pressed: None,
            tracking_mouse: false,
            tip_row_idx: None,
            tip_anchor: RECT::default(),
            tip_text: String::new(),
            tip_popup: FluentTooltipPopup::new(),
            copied_until: Some(Instant::now() + Duration::from_secs(3)),
        };

        assert_eq!(st.issue_count(), 2);
        let clip = format_entries_for_clipboard(&st.filtered_entries());
        assert!(clip.contains("[ERROR]") && clip.contains("render_final.mp4"));

        let cv = FluentCanvas::new(0, CLIENT_W, CLIENT_H).expect("activity log offscreen canvas");
        st.paint_to_canvas(&cv);
        if let Ok(dir_str) = std::env::var("VELOMOUNT_VERIFY_UI_DIR") {
            let dir = std::path::PathBuf::from(dir_str);
            let _ = std::fs::create_dir_all(&dir);
            let _ = cv.save_rounded_window_png(
                &dir.join("activity_log_dark.png"),
                8.0,
                Color::rgb(64, 64, 64),
            );
        }

        crate::i18n::set_language_preference(&prev);
    }
}
