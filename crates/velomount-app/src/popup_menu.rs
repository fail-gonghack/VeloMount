// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Windows 11 Native Fluent dark/light popup & context menu (`FluentPopupMenu`).
//!
//! Replaces classic Win32 gray/white `CreatePopupMenu` / `TrackPopupMenu` popups across all
//! dropdowns, toolbar menus, card right-click menus, and the system tray context menu with
//! a rounded, DWM-shadowed, keyboard- and wheel-navigable WinUI 3 surface.

use core::mem::{size_of, zeroed};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::fluent_ui::{
    apply_win11_popup_menu_theme, compute_scrollbar_thumb_rect, measure_singleline_text_px,
    monitor_work_area_for_window, pt_in_rect, rect, FluentCanvas, FluentFonts, FluentPalette,
    ICON_CHECK,
};
use crate::win32_ui::{
    catch_wndproc, scale_dpi, to_wide, BeginPaint, CreateWindowExW, DefWindowProcW, DestroyWindow,
    DispatchMessageW, EndPaint, GetClientRect, GetMessageW, GetModuleHandleW, GetWindowLongPtrW,
    InvalidateRect, IsWindow, LoadCursorW, PeekMessageW, PostQuitMessage, RegisterClassExW,
    ReleaseCapture,
    SetCapture, SetFocus, SetForegroundWindow, SetWindowLongPtrW, SetWindowPos, ShowWindow,
    TrackMouseEvent, TranslateMessage, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_SINGLELINE,
    DT_VCENTER, GWLP_USERDATA, HWND_TOPMOST, IDC_ARROW, MSG, PAINTSTRUCT, POINT, RECT,
    SWP_SHOWWINDOW, TME_LEAVE, TRACKMOUSEEVENT, VK_DOWN, VK_END, VK_ESCAPE, VK_HOME, VK_MENU,
    VK_NEXT, VK_PRIOR, VK_RETURN, VK_SPACE, VK_UP, WM_ACTIVATE, WM_CAPTURECHANGED, WM_CLOSE,
    WM_ERASEBKGND, WM_KEYDOWN, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSELEAVE, WM_MOUSEMOVE,
    WM_MOUSEWHEEL, WM_NCDESTROY, WM_PAINT, WM_SYSKEYDOWN, WNDCLASSEXW, WS_EX_TOOLWINDOW,
    WS_EX_TOPMOST, WS_POPUP,
};

const POPUP_MENU_CLASS_NAME: &str = "VeloMountFluentPopupMenuWnd";
const WM_KILLFOCUS: u32 = 0x0008;
static MENU_CLASS_REGISTERED: AtomicBool = AtomicBool::new(false);

/// Entry in a [`FluentPopupMenu`].
#[derive(Clone, Debug)]
pub enum PopupMenuEntry {
    Separator,
    Header {
        label: String,
    },
    Item {
        id: usize,
        label: String,
        icon: &'static str,
        /// Optional unified vector protocol tile (`drive_icon::ICON_IDX_*`, 1:1 with Explorer & Dashboard).
        protocol_icon_idx: Option<i32>,
        checked: bool,
        enabled: bool,
        danger: bool,
    },
}

impl PopupMenuEntry {
    pub fn item(id: usize, label: impl Into<String>) -> Self {
        Self::Item {
            id,
            label: label.into(),
            icon: "",
            protocol_icon_idx: None,
            checked: false,
            enabled: true,
            danger: false,
        }
    }

    pub fn with_icon(mut self, glyph: &'static str) -> Self {
        if let Self::Item { ref mut icon, .. } = self {
            *icon = glyph;
        }
        self
    }

    pub fn with_protocol_icon(mut self, icon_idx: i32) -> Self {
        if let Self::Item {
            ref mut protocol_icon_idx,
            ..
        } = self
        {
            *protocol_icon_idx = Some(icon_idx);
        }
        self
    }

    pub fn with_checked(mut self, is_checked: bool) -> Self {
        if let Self::Item {
            ref mut checked, ..
        } = self
        {
            *checked = is_checked;
        }
        self
    }

    pub fn with_enabled(mut self, is_enabled: bool) -> Self {
        if let Self::Item {
            ref mut enabled, ..
        } = self
        {
            *enabled = is_enabled;
        }
        self
    }

    pub fn with_danger(mut self, is_danger: bool) -> Self {
        if let Self::Item { ref mut danger, .. } = self {
            *danger = is_danger;
        }
        self
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PopupMenuConfig {
    pub min_width_px: i32,
    /// When `true` (e.g. taskbar tray menu), prefers opening upward above `anchor_screen_pt.y`.
    pub align_bottom: bool,
}

#[derive(Clone, Debug)]
pub struct PopupRowGeom {
    pub entry_idx: usize,
    pub top_y: i32,
    pub height: i32,
}

#[derive(Clone, Debug)]
pub struct PopupMenuMetrics {
    pub win_rc: RECT,
    pub content_h: i32,
    pub view_h: i32,
    pub max_scroll: i32,
    pub initial_scroll: i32,
    pub has_any_icon_or_badge: bool,
    pub has_any_check: bool,
    pub rows: Vec<PopupRowGeom>,
}

/// Pure geometry calculator for `FluentPopupMenu` (unit-testable without spawning a modal loop).
pub fn compute_popup_menu_metrics(
    entries: &[PopupMenuEntry],
    cfg: PopupMenuConfig,
    fonts: &FluentFonts,
    work_rc: RECT,
    anchor_pt: POINT,
    dpi: u32,
) -> PopupMenuMetrics {
    let pad_outer = scale_dpi(5, dpi);
    let mut has_any_icon_or_badge = false;
    let mut has_any_check = false;
    let mut has_any_badge = false;

    for e in entries {
        if let PopupMenuEntry::Item {
            icon,
            protocol_icon_idx,
            checked,
            ..
        } = e
        {
            if !icon.is_empty() || protocol_icon_idx.is_some() {
                has_any_icon_or_badge = true;
            }
            if protocol_icon_idx.is_some() {
                has_any_badge = true;
            }
            if *checked {
                has_any_check = true;
            }
        }
    }

    let left_gutter = if has_any_badge {
        scale_dpi(34, dpi)
    } else if has_any_icon_or_badge {
        scale_dpi(28, dpi)
    } else {
        scale_dpi(12, dpi)
    };
    let right_gutter = if has_any_check {
        scale_dpi(30, dpi)
    } else {
        scale_dpi(14, dpi)
    };

    let mut max_text_w = 0i32;
    let mut rows = Vec::with_capacity(entries.len());
    let mut cur_y = 0i32;
    let mut checked_row_center: Option<i32> = None;

    for (idx, e) in entries.iter().enumerate() {
        let h = match e {
            PopupMenuEntry::Separator => scale_dpi(9, dpi),
            PopupMenuEntry::Header { label } => {
                let w = measure_singleline_text_px(label, fonts.caption_bold);
                max_text_w = max_text_w.max(w);
                scale_dpi(26, dpi)
            }
            PopupMenuEntry::Item {
                label,
                protocol_icon_idx,
                checked,
                ..
            } => {
                let f = if *checked { fonts.body_bold } else { fonts.body };
                let w = measure_singleline_text_px(label, f);
                max_text_w = max_text_w.max(w);
                let rh = if protocol_icon_idx.is_some() {
                    scale_dpi(34, dpi)
                } else {
                    scale_dpi(31, dpi)
                };
                if *checked && checked_row_center.is_none() {
                    checked_row_center = Some(cur_y + rh / 2);
                }
                rh
            }
        };
        rows.push(PopupRowGeom {
            entry_idx: idx,
            top_y: cur_y,
            height: h,
        });
        cur_y += h;
    }

    let content_h = cur_y.max(scale_dpi(24, dpi));
    let work_w = (work_rc.right - work_rc.left).max(320);
    let work_h = (work_rc.bottom - work_rc.top).max(240);
    let max_view_h = (work_h - scale_dpi(32, dpi)).min(scale_dpi(428, dpi));
    let needs_scroll = content_h > max_view_h;
    let view_h = content_h.min(max_view_h);
    let max_scroll = (content_h - view_h).max(0);

    let scroll_gutter = if needs_scroll { scale_dpi(12, dpi) } else { 0 };
    let desired_w = pad_outer * 2 + left_gutter + max_text_w + right_gutter + scroll_gutter + scale_dpi(6, dpi);
    let win_w = desired_w
        .max(cfg.min_width_px)
        .max(scale_dpi(132, dpi))
        .min(work_w - scale_dpi(16, dpi));
    let win_h = view_h + pad_outer * 2;

    let margin = scale_dpi(6, dpi);
    let x = anchor_pt
        .x
        .clamp(work_rc.left + margin, (work_rc.right - margin - win_w).max(work_rc.left + margin));

    let y = if cfg.align_bottom {
        let up_y = anchor_pt.y - win_h;
        if up_y >= work_rc.top + margin {
            up_y
        } else {
            anchor_pt
                .y
                .clamp(work_rc.top + margin, (work_rc.bottom - margin - win_h).max(work_rc.top + margin))
        }
    } else if anchor_pt.y + win_h <= work_rc.bottom - margin {
        anchor_pt.y.max(work_rc.top + margin)
    } else {
        let above = anchor_pt.y - win_h - scale_dpi(4, dpi);
        if above >= work_rc.top + margin {
            above
        } else {
            (work_rc.bottom - margin - win_h).max(work_rc.top + margin)
        }
    };

    let initial_scroll = if max_scroll > 0 {
        if let Some(cy) = checked_row_center {
            (cy - view_h / 2).clamp(0, max_scroll)
        } else {
            0
        }
    } else {
        0
    };

    PopupMenuMetrics {
        win_rc: rect(x, y, win_w, win_h),
        content_h,
        view_h,
        max_scroll,
        initial_scroll,
        has_any_icon_or_badge,
        has_any_check,
        rows,
    }
}

pub struct PopupPaintState<'a> {
    pub entries: &'a [PopupMenuEntry],
    pub metrics: &'a PopupMenuMetrics,
    pub scroll_y: i32,
    pub hovered_idx: Option<usize>,
    pub pressed_idx: Option<usize>,
    pub scrollbar_active: bool,
    pub palette: &'a FluentPalette,
    pub fonts: &'a FluentFonts,
    pub dpi: u32,
}

/// Renders the Fluent popup menu surface onto `cv` (reusable in live windows and headless visual tests).
pub fn paint_popup_menu_canvas(cv: &FluentCanvas, st: &PopupPaintState<'_>) {
    let p = st.palette;
    let d = st.dpi;
    let pad = scale_dpi(5, d);
    let full_rc = rect(0, 0, cv.width, cv.height);

    cv.fill_rect(full_rc, p.bg_card);
    // Crisp 1px outer frame fallback for Windows 10 (blends seamlessly with Win11 DWM border)
    cv.stroke_round_rect_f(
        0.5,
        0.5,
        (cv.width as f32 - 1.0).max(1.0),
        (cv.height as f32 - 1.0).max(1.0),
        (scale_dpi(8, d) as f32 - 0.5).max(0.0),
        p.tooltip_border,
        1.0,
    );

    let has_badge = st.entries.iter().any(|e| {
        matches!(
            e,
            PopupMenuEntry::Item {
                protocol_icon_idx: Some(_),
                ..
            }
        )
    });
    let left_gutter = if has_badge {
        scale_dpi(34, d)
    } else if st.metrics.has_any_icon_or_badge {
        scale_dpi(28, d)
    } else {
        scale_dpi(12, d)
    };
    let right_gutter = if st.metrics.has_any_check {
        scale_dpi(28, d)
    } else {
        scale_dpi(12, d)
    };
    let scroll_reserve = if st.metrics.max_scroll > 0 {
        scale_dpi(11, d)
    } else {
        0
    };

    let viewport_rc = rect(
        pad,
        pad,
        (cv.width - pad * 2 - scroll_reserve).max(20),
        (cv.height - pad * 2).max(16),
    );
    let saved_clip = cv.set_clip_rect(viewport_rc);

    for rg in &st.metrics.rows {
        let ry = pad + rg.top_y - st.scroll_y;
        let rh = rg.height;
        if ry + rh < viewport_rc.top || ry > viewport_rc.bottom {
            continue;
        }
        let item_rc = rect(viewport_rc.left, ry, viewport_rc.right - viewport_rc.left, rh);

        match &st.entries[rg.entry_idx] {
            PopupMenuEntry::Separator => {
                let mid_y = ry + rh / 2;
                cv.draw_hline(
                    item_rc.left + scale_dpi(6, d),
                    item_rc.right - scale_dpi(6, d),
                    mid_y,
                    p.border_divider,
                );
            }
            PopupMenuEntry::Header { label } => {
                let txt_rc = rect(
                    item_rc.left + scale_dpi(10, d),
                    ry,
                    (item_rc.right - item_rc.left - scale_dpi(16, d)).max(10),
                    rh,
                );
                cv.draw_text(
                    txt_rc,
                    label,
                    st.fonts.caption_bold,
                    p.text_secondary,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
            }
            PopupMenuEntry::Item {
                label,
                icon,
                protocol_icon_idx,
                checked,
                enabled,
                danger,
                ..
            } => {
                let is_hot = *enabled && st.hovered_idx == Some(rg.entry_idx);
                let is_down = *enabled && st.pressed_idx == Some(rg.entry_idx);
                let r_hi = scale_dpi(4, d) as f32;

                if is_down || is_hot || *checked {
                    let bg = if *danger && (is_hot || is_down) {
                        p.danger_soft_bg
                    } else if is_down {
                        p.btn_sec_pressed
                    } else if *checked && is_hot {
                        p.bg_nav_hover
                    } else if *checked {
                        p.bg_nav_selected
                    } else {
                        p.bg_nav_hover
                    };
                    cv.fill_round_rect_f(
                        item_rc.left as f32,
                        (ry + scale_dpi(1, d)) as f32,
                        (item_rc.right - item_rc.left) as f32,
                        (rh - scale_dpi(2, d)).max(4) as f32,
                        r_hi,
                        bg,
                    );
                }

                if *checked {
                    let bar_w = scale_dpi(3, d).max(2) as f32;
                    let bar_h = scale_dpi(16, d) as f32;
                    cv.fill_round_rect_f(
                        (item_rc.left + scale_dpi(2, d)) as f32,
                        ry as f32 + (rh as f32 - bar_h) * 0.5,
                        bar_w,
                        bar_h,
                        bar_w * 0.5,
                        p.accent_indicator,
                    );
                }

                let fg = if !*enabled {
                    p.text_muted
                } else if *danger {
                    p.danger_text
                } else {
                    p.text_primary
                };

                if let Some(proto_idx) = protocol_icon_idx {
                    let ts = scale_dpi(22, d);
                    let tx = item_rc.left + scale_dpi(8, d);
                    let ty = ry + (rh - ts) / 2;
                    cv.draw_protocol_tile(rect(tx, ty, ts, ts), *proto_idx, p.is_dark);
                } else if !icon.is_empty() && st.fonts.icon_sm != 0 {
                    let icon_rc = rect(
                        item_rc.left + scale_dpi(7, d),
                        ry,
                        scale_dpi(18, d),
                        rh,
                    );
                    cv.draw_text(
                        icon_rc,
                        icon,
                        st.fonts.icon_sm,
                        if !*enabled {
                            p.text_muted
                        } else if *danger {
                            p.danger_text
                        } else {
                            p.text_secondary
                        },
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                }

                let txt_left = item_rc.left + left_gutter;
                let txt_right = (item_rc.right - right_gutter).max(txt_left + 8);
                cv.draw_text(
                    rect(txt_left, ry, txt_right - txt_left, rh),
                    label,
                    if *checked {
                        st.fonts.body_bold
                    } else {
                        st.fonts.body
                    },
                    fg,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );

                if *checked {
                    let chk_rc = rect(
                        item_rc.right - scale_dpi(24, d),
                        ry,
                        scale_dpi(18, d),
                        rh,
                    );
                    if st.fonts.icon_sm != 0 {
                        cv.draw_text(
                            chk_rc,
                            ICON_CHECK,
                            st.fonts.icon_sm,
                            p.accent_indicator,
                            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                        );
                    } else {
                        cv.draw_text(
                            chk_rc,
                            "✓",
                            st.fonts.caption_bold,
                            p.accent_indicator,
                            DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                        );
                    }
                }
            }
        }
    }

    cv.reset_clip(saved_clip);

    if st.metrics.max_scroll > 0 {
        let track_rc = RECT {
            left: cv.width - pad - scale_dpi(8, d),
            top: pad + scale_dpi(2, d),
            right: cv.width - pad,
            bottom: (cv.height - pad - scale_dpi(2, d)).max(pad + scale_dpi(20, d)),
        };
        if let Some(thumb_rc) = compute_scrollbar_thumb_rect(
            track_rc,
            st.metrics.content_h,
            st.metrics.view_h,
            st.scroll_y,
            scale_dpi(24, d),
        ) {
            cv.draw_scrollbar(track_rc, thumb_rc, st.scrollbar_active, p, d);
        }
    }
}

struct PopupRuntimeState {
    entries: Vec<PopupMenuEntry>,
    metrics: PopupMenuMetrics,
    palette: FluentPalette,
    fonts: FluentFonts,
    dpi: u32,
    scroll_y: i32,
    hovered_idx: Option<usize>,
    pressed_idx: Option<usize>,
    dragging_scroll: Option<i32>,
    hover_scroll: bool,
    tracking_mouse: bool,
    chosen_id: Option<usize>,
    closed: bool,
}

impl PopupRuntimeState {
    fn scrollbar_track_rc(&self, client_w: i32, client_h: i32) -> RECT {
        let pad = scale_dpi(5, self.dpi);
        RECT {
            left: client_w - pad - scale_dpi(8, self.dpi),
            top: pad + scale_dpi(2, self.dpi),
            right: client_w - pad,
            bottom: (client_h - pad - scale_dpi(2, self.dpi)).max(pad + scale_dpi(20, self.dpi)),
        }
    }

    fn hit_test_entry(&self, x: i32, y: i32, client_w: i32, client_h: i32) -> Option<usize> {
        let pad = scale_dpi(5, self.dpi);
        let scroll_reserve = if self.metrics.max_scroll > 0 {
            scale_dpi(11, self.dpi)
        } else {
            0
        };
        let viewport_rc = rect(
            pad,
            pad,
            (client_w - pad * 2 - scroll_reserve).max(20),
            (client_h - pad * 2).max(16),
        );
        if !pt_in_rect(viewport_rc, x, y) {
            return None;
        }
        let content_y = y - pad + self.scroll_y;
        for rg in &self.metrics.rows {
            if content_y >= rg.top_y && content_y < rg.top_y + rg.height {
                if let PopupMenuEntry::Item { enabled: true, .. } = self.entries[rg.entry_idx] {
                    return Some(rg.entry_idx);
                }
                return None;
            }
        }
        None
    }

    fn ensure_entry_visible(&mut self, entry_idx: usize) {
        if self.metrics.max_scroll <= 0 {
            return;
        }
        if let Some(rg) = self.metrics.rows.iter().find(|r| r.entry_idx == entry_idx) {
            if rg.top_y < self.scroll_y {
                self.scroll_y = rg.top_y.clamp(0, self.metrics.max_scroll);
            } else if rg.top_y + rg.height > self.scroll_y + self.metrics.view_h {
                self.scroll_y =
                    (rg.top_y + rg.height - self.metrics.view_h).clamp(0, self.metrics.max_scroll);
            }
        }
    }

    fn move_keyboard_selection(&mut self, delta: isize, to_edge: Option<bool>) {
        let enabled_indices: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(i, e)| match e {
                PopupMenuEntry::Item { enabled: true, .. } => Some(i),
                _ => None,
            })
            .collect();
        if enabled_indices.is_empty() {
            return;
        }
        let next_idx = if let Some(first) = to_edge {
            if first {
                enabled_indices[0]
            } else {
                *enabled_indices.last().unwrap()
            }
        } else if let Some(cur) = self.hovered_idx {
            if let Some(pos) = enabled_indices.iter().position(|&i| i == cur) {
                let len = enabled_indices.len() as isize;
                let next_pos = (pos as isize + delta).rem_euclid(len) as usize;
                enabled_indices[next_pos]
            } else if delta >= 0 {
                enabled_indices[0]
            } else {
                *enabled_indices.last().unwrap()
            }
        } else if delta >= 0 {
            enabled_indices[0]
        } else {
            *enabled_indices.last().unwrap()
        };
        self.hovered_idx = Some(next_idx);
        self.ensure_entry_visible(next_idx);
    }
}

/// Displays a dark/light-synced Windows 11 Fluent popup menu synchronously and returns the
/// selected `Item::id` (or `None` if dismissed via outside click or `Esc`).
pub fn show_fluent_popup_menu(
    owner_hwnd: isize,
    anchor_screen_pt: POINT,
    entries: &[PopupMenuEntry],
    cfg: PopupMenuConfig,
    dpi: u32,
) -> Option<usize> {
    if entries.is_empty() {
        return None;
    }
    let eff_dpi = dpi.max(96);
    let h_inst = unsafe { GetModuleHandleW(core::ptr::null()) };
    let cls_w = to_wide(POPUP_MENU_CLASS_NAME);
    if !MENU_CLASS_REGISTERED.swap(true, Ordering::SeqCst) {
        let wc = WNDCLASSEXW {
            cb_size: size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfn_wnd_proc: Some(popup_menu_wnd_proc),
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
            RegisterClassExW(&wc);
        }
    }

    let palette = FluentPalette::from_system();
    let fonts = FluentFonts::new(eff_dpi);
    let work_rc = monitor_work_area_for_window(owner_hwnd);
    let metrics = compute_popup_menu_metrics(entries, cfg, &fonts, work_rc, anchor_screen_pt, eff_dpi);

    let initial_hover = entries.iter().position(|e| {
        matches!(
            e,
            PopupMenuEntry::Item {
                checked: true,
                enabled: true,
                ..
            }
        )
    });

    let win_w = metrics.win_rc.right - metrics.win_rc.left;
    let win_h = metrics.win_rc.bottom - metrics.win_rc.top;
    let empty = [0u16];
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            cls_w.as_ptr(),
            empty.as_ptr(),
            WS_POPUP,
            metrics.win_rc.left,
            metrics.win_rc.top,
            win_w,
            win_h,
            owner_hwnd,
            0,
            h_inst,
            core::ptr::null_mut(),
        )
    };
    if hwnd == 0 {
        return None;
    }

    let mut state = Box::new(PopupRuntimeState {
        entries: entries.to_vec(),
        scroll_y: metrics.initial_scroll,
        metrics,
        palette,
        fonts,
        dpi: eff_dpi,
        hovered_idx: initial_hover,
        pressed_idx: None,
        dragging_scroll: None,
        hover_scroll: false,
        tracking_mouse: false,
        chosen_id: None,
        closed: false,
    });
    let state_ptr: *mut PopupRuntimeState = &mut *state;
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
    }

    apply_win11_popup_menu_theme(hwnd, &state.palette);
    unsafe {
        SetWindowPos(
            hwnd,
            HWND_TOPMOST,
            state.metrics.win_rc.left,
            state.metrics.win_rc.top,
            win_w,
            win_h,
            SWP_SHOWWINDOW,
        );
        SetForegroundWindow(hwnd);
        SetFocus(hwnd);
        InvalidateRect(hwnd, core::ptr::null(), 0);
    }

    let mut quit_code: Option<i32> = None;
    let mut msg = MSG::default();
    while !state.closed && unsafe { IsWindow(hwnd) } != 0 {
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

    let chosen = state.chosen_id;
    unsafe {
        if IsWindow(hwnd) != 0 {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            DestroyWindow(hwnd);
        }
        if let Some(code) = quit_code {
            PostQuitMessage(code);
        } else {
            // Drain residual activation messages so closing does not double-trigger parent clicks
            let mut tmp = MSG::default();
            let _ = PeekMessageW(&mut tmp, 0, 0, 0, 0);
            if owner_hwnd != 0 && IsWindow(owner_hwnd) != 0 {
                SetForegroundWindow(owner_hwnd);
            }
        }
    }
    chosen
}

unsafe extern "system" fn popup_menu_wnd_proc(
    hwnd: isize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    catch_wndproc("popup_menu_wnd_proc", || {
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut PopupRuntimeState;
        if ptr.is_null() {
            return unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) };
        }
        let st = unsafe { &mut *ptr };

        match msg {
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                let mut ps: PAINTSTRUCT = unsafe { zeroed() };
                let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
                if hdc != 0 {
                    let mut crc = RECT::default();
                    unsafe {
                        GetClientRect(hwnd, &mut crc);
                    }
                    if let Some(cv) = FluentCanvas::new(hdc, crc.right, crc.bottom) {
                        paint_popup_menu_canvas(
                            &cv,
                            &PopupPaintState {
                                entries: &st.entries,
                                metrics: &st.metrics,
                                scroll_y: st.scroll_y,
                                hovered_idx: st.hovered_idx,
                                pressed_idx: st.pressed_idx,
                                scrollbar_active: st.dragging_scroll.is_some() || st.hover_scroll,
                                palette: &st.palette,
                                fonts: &st.fonts,
                                dpi: st.dpi,
                            },
                        );
                        cv.present_to(hdc);
                    }
                    unsafe {
                        EndPaint(hwnd, &ps);
                    }
                }
                0
            }
            WM_ACTIVATE => {
                if (w_param & 0xFFFF) == 0 && !st.closed {
                    st.closed = true;
                    unsafe {
                        ShowWindow(hwnd, 0);
                    }
                }
                0
            }
            WM_KILLFOCUS => {
                if !st.closed {
                    st.closed = true;
                    unsafe {
                        ShowWindow(hwnd, 0);
                    }
                }
                0
            }
            WM_MOUSEMOVE => {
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
                let mut crc = RECT::default();
                unsafe {
                    GetClientRect(hwnd, &mut crc);
                }

                if let Some(grab_off) = st.dragging_scroll {
                    let track_rc = st.scrollbar_track_rc(crc.right, crc.bottom);
                    if let Some(thumb_rc) = compute_scrollbar_thumb_rect(
                        track_rc,
                        st.metrics.content_h,
                        st.metrics.view_h,
                        st.scroll_y,
                        scale_dpi(24, st.dpi),
                    ) {
                        let avail = ((track_rc.bottom - track_rc.top)
                            - (thumb_rc.bottom - thumb_rc.top))
                            .max(1);
                        let rel = (y - grab_off - track_rc.top).clamp(0, avail);
                        let next =
                            ((rel as i64 * st.metrics.max_scroll as i64) / (avail as i64)) as i32;
                        if next != st.scroll_y {
                            st.scroll_y = next.clamp(0, st.metrics.max_scroll);
                            unsafe {
                                InvalidateRect(hwnd, core::ptr::null(), 0);
                            }
                        }
                    }
                    return 0;
                }

                let on_sb = st.metrics.max_scroll > 0
                    && pt_in_rect(st.scrollbar_track_rc(crc.right, crc.bottom), x, y);
                let next_hot = if on_sb {
                    None
                } else {
                    st.hit_test_entry(x, y, crc.right, crc.bottom)
                };
                if next_hot != st.hovered_idx || on_sb != st.hover_scroll {
                    st.hovered_idx = next_hot;
                    st.hover_scroll = on_sb;
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                }
                0
            }
            WM_MOUSELEAVE => {
                st.tracking_mouse = false;
                if st.hovered_idx.take().is_some() || st.hover_scroll {
                    st.hover_scroll = false;
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                }
                0
            }
            WM_MOUSEWHEEL => {
                if st.metrics.max_scroll > 0 {
                    let delta = ((w_param >> 16) & 0xFFFF) as i16 as i32;
                    let step = scale_dpi(36, st.dpi);
                    let next =
                        (st.scroll_y - (delta / 120) * step).clamp(0, st.metrics.max_scroll);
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
                st.dragging_scroll = None;
                0
            }
            WM_LBUTTONDOWN => {
                let x = (l_param & 0xFFFF) as i16 as i32;
                let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                let mut crc = RECT::default();
                unsafe {
                    GetClientRect(hwnd, &mut crc);
                }
                if st.metrics.max_scroll > 0 {
                    let track_rc = st.scrollbar_track_rc(crc.right, crc.bottom);
                    if let Some(thumb_rc) = compute_scrollbar_thumb_rect(
                        track_rc,
                        st.metrics.content_h,
                        st.metrics.view_h,
                        st.scroll_y,
                        scale_dpi(24, st.dpi),
                    ) {
                        if pt_in_rect(thumb_rc, x, y) {
                            st.dragging_scroll = Some(y - thumb_rc.top);
                            unsafe {
                                SetCapture(hwnd);
                                InvalidateRect(hwnd, core::ptr::null(), 0);
                            }
                            return 0;
                        } else if pt_in_rect(track_rc, x, y) {
                            let page = (st.metrics.view_h - scale_dpi(32, st.dpi)).max(32);
                            st.scroll_y = if y < thumb_rc.top {
                                st.scroll_y - page
                            } else {
                                st.scroll_y + page
                            }
                            .clamp(0, st.metrics.max_scroll);
                            unsafe {
                                InvalidateRect(hwnd, core::ptr::null(), 0);
                            }
                            return 0;
                        }
                    }
                }
                st.pressed_idx = st.hit_test_entry(x, y, crc.right, crc.bottom);
                unsafe {
                    InvalidateRect(hwnd, core::ptr::null(), 0);
                }
                0
            }
            WM_LBUTTONUP => {
                if st.dragging_scroll.take().is_some() {
                    unsafe {
                        ReleaseCapture();
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                    return 0;
                }
                let x = (l_param & 0xFFFF) as i16 as i32;
                let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                let mut crc = RECT::default();
                unsafe {
                    GetClientRect(hwnd, &mut crc);
                }
                let hit = st.hit_test_entry(x, y, crc.right, crc.bottom);
                let _ = st.pressed_idx.take();
                if let Some(idx) = hit {
                    if let PopupMenuEntry::Item {
                        id, enabled: true, ..
                    } = st.entries[idx]
                    {
                        st.chosen_id = Some(id);
                        st.closed = true;
                        unsafe {
                            ShowWindow(hwnd, 0);
                        }
                        return 0;
                    }
                }
                unsafe {
                    InvalidateRect(hwnd, core::ptr::null(), 0);
                }
                0
            }
            WM_KEYDOWN | WM_SYSKEYDOWN => {
                match w_param {
                    x if x == VK_ESCAPE || x == (VK_MENU as usize) => {
                        st.closed = true;
                        unsafe {
                            ShowWindow(hwnd, 0);
                        }
                    }
                    VK_UP => {
                        st.move_keyboard_selection(-1, None);
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                    VK_DOWN => {
                        st.move_keyboard_selection(1, None);
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                    VK_HOME | VK_PRIOR => {
                        st.move_keyboard_selection(0, Some(true));
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                    VK_END | VK_NEXT => {
                        st.move_keyboard_selection(0, Some(false));
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                    VK_RETURN | VK_SPACE => {
                        if let Some(idx) = st.hovered_idx {
                            if let PopupMenuEntry::Item {
                                id, enabled: true, ..
                            } = st.entries[idx]
                            {
                                st.chosen_id = Some(id);
                                st.closed = true;
                                unsafe {
                                    ShowWindow(hwnd, 0);
                                }
                            }
                        }
                    }
                    _ => {}
                }
                0
            }
            WM_CLOSE => {
                st.closed = true;
                unsafe {
                    ShowWindow(hwnd, 0);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProfileBackendKind;
    use crate::drive_icon::{icon_index_for_backend_kind, ICON_IDX_MEGA};
    use crate::fluent_ui::backend_visual_spec;

    #[test]
    fn popup_menu_metrics_and_offscreen_render_handle_badges_checks_and_scroll() {
        let palette = FluentPalette::dark();
        let fonts = FluentFonts::new(96);
        let mut entries = Vec::new();
        for (i, kind) in [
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
        ]
        .into_iter()
        .enumerate()
        {
            let (tag, _, _, _) = backend_visual_spec(kind, true);
            entries.push(
                PopupMenuEntry::item(100 + i, format!("{tag} — Protocol #{i}"))
                    .with_protocol_icon(icon_index_for_backend_kind(kind))
                    .with_checked(i == 2),
            );
        }
        entries.push(
            PopupMenuEntry::item(200, "MEGA — WebDAV")
                .with_protocol_icon(ICON_IDX_MEGA),
        );

        let work = rect(0, 0, 1280, 720);
        let metrics = compute_popup_menu_metrics(
            &entries,
            PopupMenuConfig {
                min_width_px: 300,
                align_bottom: false,
            },
            &fonts,
            work,
            POINT { x: 220, y: 120 },
            96,
        );
        assert!(metrics.win_rc.right - metrics.win_rc.left >= 300);
        assert_eq!(metrics.max_scroll, 0);

        let cv = FluentCanvas::new(0, metrics.win_rc.right - metrics.win_rc.left, metrics.win_rc.bottom - metrics.win_rc.top)
            .expect("popup menu offscreen canvas");
        paint_popup_menu_canvas(
            &cv,
            &PopupPaintState {
                entries: &entries,
                metrics: &metrics,
                scroll_y: 0,
                hovered_idx: Some(0),
                pressed_idx: None,
                scrollbar_active: false,
                palette: &palette,
                fonts: &fonts,
                dpi: 96,
            },
        );

        // Overflowing 25-item drive list activates scrolling and centers initial checked item
        let many: Vec<PopupMenuEntry> = (0..25)
            .map(|i| PopupMenuEntry::item(i + 1, format!("Drive Letter #{i}")).with_checked(i == 20))
            .collect();
        let m_scroll = compute_popup_menu_metrics(
            &many,
            PopupMenuConfig {
                min_width_px: 160,
                align_bottom: false,
            },
            &fonts,
            work,
            POINT { x: 200, y: 200 },
            96,
        );
        assert!(m_scroll.max_scroll > 0);
        assert!(m_scroll.initial_scroll > 0);
    }
}
