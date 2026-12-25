// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Lightweight resident Win32 System Tray host (`Shell_NotifyIconW`).

use core::mem::{size_of, zeroed};
use std::sync::Arc;

use crate::about_wnd::{close_about_if_open, show_about_window, VELOMOUNT_FEEDBACK_URL};
use crate::i18n::{t, tf};
use crate::manager::{MountManager, MountState, NoticeLevel};
use crate::settings_wnd::{
    close_settings_if_open, refresh_settings_if_open, settings_window_hwnd, show_settings_window,
};
use crate::win32_ui::{
    catch_wndproc, copy_wide_fixed, create_brand_icon, is_windows_startup_enabled,
    is_winfsp_missing, prompt_winfsp_install_guide, set_windows_startup_enabled, shell_open,
    show_tray_balloon, to_wide, trim_working_set, AppendMenuW, CreatePopupMenu, CreateWindowExW,
    DefWindowProcW, DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos,
    GetMessageW, GetModuleHandleW, GetWindowLongPtrW, IsDialogMessageW, PostMessageW,
    PostQuitMessage, RegisterClassExW, SetForegroundWindow, SetWindowLongPtrW, Shell_NotifyIconW,
    TrackPopupMenu, TranslateMessage, GWLP_USERDATA, MF_CHECKED, MF_GRAYED, MF_SEPARATOR,
    MF_STRING, MSG, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIIF_ERROR, NIIF_INFO, NIIF_WARNING, NIM_ADD,
    NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW, POINT, TPM_BOTTOMALIGN, TPM_RETURNCMD,
    TPM_RIGHTBUTTON, WM_APP_MOUNT_UPDATED, WM_APP_NOTIFICATION, WM_APP_SHOW_SETTINGS,
    WM_APP_TRAY_ICON, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONDBLCLK,
    WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSEXW,
};

pub const TRAY_HOST_CLASS_NAME: &str = "VeloMountTrayHostWnd";
const TRAY_ICON_ID: u32 = 1;

const IDM_OPEN_SETTINGS: usize = 4001;
const IDM_OPEN_ABOUT: usize = 4002;
const IDM_UNMOUNT_ALL: usize = 4003;
const IDM_EXIT_APP: usize = 4004;
const IDM_TOGGLE_STARTUP: usize = 4005;
const IDM_TOGGLE_NOTIFICATIONS: usize = 4006;
const IDM_OPEN_FEEDBACK: usize = 4007;
const IDM_PROFILE_TOGGLE_BASE: usize = 4100;
const IDM_PROFILE_EXPLORE_BASE: usize = 4500;
const IDM_PROFILE_REFRESH_CACHE_BASE: usize = 4900;

pub struct TrayHost {
    pub hwnd: isize,
    pub icon_idle: isize,
    pub icon_active: isize,
    manager: Arc<MountManager>,
}

struct TrayProcState {
    manager: Arc<MountManager>,
    icon_idle: isize,
    icon_active: isize,
}

impl TrayHost {
    /// Initializes the hidden Win32 tray host window and registers the system tray icon.
    pub fn create(manager: Arc<MountManager>, register_shell_icon: bool) -> Result<Self, String> {
        let h_inst = unsafe { GetModuleHandleW(core::ptr::null()) };
        let cls_w = to_wide(TRAY_HOST_CLASS_NAME);

        let icon_idle = create_brand_icon(false);
        let icon_active = create_brand_icon(true);

        let wc = WNDCLASSEXW {
            cb_size: size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfn_wnd_proc: Some(tray_wnd_proc),
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance: h_inst,
            h_icon: icon_idle,
            h_cursor: 0,
            hbr_background: 0,
            lpsz_menu_name: core::ptr::null(),
            lpsz_class_name: cls_w.as_ptr(),
            h_icon_sm: icon_idle,
        };
        unsafe {
            RegisterClassExW(&wc);
        }

        let title_w = to_wide("VeloMountTrayHost");
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                cls_w.as_ptr(),
                title_w.as_ptr(),
                0, // Hidden top-level window (no WS_VISIBLE) so Shell_NotifyIconW & TrackPopupMenu work cleanly
                0,
                0,
                0,
                0,
                0,
                0,
                h_inst,
                core::ptr::null_mut(),
            )
        };
        if hwnd == 0 {
            return Err(String::from("failed creating VeloMountTrayHost window"));
        }

        manager.set_notify_hwnd(hwnd);

        let proc_state = Box::into_raw(Box::new(TrayProcState {
            manager: manager.clone(),
            icon_idle,
            icon_active,
        }));
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, proc_state as isize);
        }

        if register_shell_icon {
            update_tray_icon(hwnd, icon_idle, t("tray.tip.idle"), true);
        }

        Ok(Self {
            hwnd,
            icon_idle,
            icon_active,
            manager,
        })
    }

    /// Runs the standard Win32 message loop until `Exit` posts `WM_QUIT`.
    pub fn run_message_loop(&self, open_settings_initially: bool) {
        let winfsp_missing = is_winfsp_missing();
        if !winfsp_missing {
            // Trigger auto-mount profiles in the background
            for (prof, _) in self.manager.snapshot() {
                if prof.auto_mount {
                    self.manager.start_mount_async(&prof.id);
                }
            }
        }

        if open_settings_initially || self.manager.snapshot().is_empty() || winfsp_missing {
            let settings_h = show_settings_window(self.manager.clone(), self.icon_idle);
            if winfsp_missing {
                prompt_winfsp_install_guide(settings_h);
            }
        } else {
            trim_working_set();
        }

        let mut msg = MSG::default();
        loop {
            let r = unsafe { GetMessageW(&mut msg, 0, 0, 0) };
            if r <= 0 {
                break;
            }
            let settings_h = settings_window_hwnd();
            if settings_h != 0 && unsafe { IsDialogMessageW(settings_h, &mut msg) } != 0 {
                continue;
            }
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    pub fn shutdown(&self, remove_shell_icon: bool) {
        close_about_if_open();
        close_settings_if_open();
        self.manager.unmount_all_blocking();

        if remove_shell_icon {
            let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
            nid.cb_size = size_of::<NOTIFYICONDATAW>() as u32;
            nid.h_wnd = self.hwnd;
            nid.u_id = TRAY_ICON_ID;
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &nid);
            }
        }

        if self.hwnd != 0 {
            let raw =
                unsafe { SetWindowLongPtrW(self.hwnd, GWLP_USERDATA, 0) } as *mut TrayProcState;
            if !raw.is_null() {
                unsafe {
                    drop(Box::from_raw(raw));
                }
            }
            unsafe {
                DestroyWindow(self.hwnd);
            }
        }

        unsafe {
            if self.icon_idle != 0 {
                DestroyIcon(self.icon_idle);
            }
            if self.icon_active != 0 {
                DestroyIcon(self.icon_active);
            }
        }
    }
}

fn update_tray_icon(hwnd: isize, hicon: isize, tooltip: &str, is_add: bool) {
    let mut nid: NOTIFYICONDATAW = unsafe { zeroed() };
    nid.cb_size = size_of::<NOTIFYICONDATAW>() as u32;
    nid.h_wnd = hwnd;
    nid.u_id = TRAY_ICON_ID;
    nid.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.u_callback_message = WM_APP_TRAY_ICON;
    nid.h_icon = hicon;
    copy_wide_fixed(tooltip, &mut nid.sz_tip);

    let cmd = if is_add { NIM_ADD } else { NIM_MODIFY };
    unsafe {
        Shell_NotifyIconW(cmd, &nid);
    }
}

fn show_tray_context_menu(hwnd: isize, st: &TrayProcState) {
    let hmenu = unsafe { CreatePopupMenu() };
    if hmenu == 0 {
        return;
    }

    let snap = st.manager.snapshot();
    let active_cnt = st.manager.active_mount_count();
    let header = to_wide(&tf("tray.menu.header", &[("count", &active_cnt.to_string())]));
    unsafe {
        AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, header.as_ptr());
        AppendMenuW(hmenu, MF_SEPARATOR, 0, core::ptr::null());
    }

    for (idx, (prof, state)) in snap.iter().enumerate().take(50) {
        match state {
            MountState::Mounted { drive } => {
                let ro_tag = if prof.read_only {
                    format!(" [{}]", t("common.read_only_tag"))
                } else {
                    String::new()
                };
                let item = to_wide(&tf(
                    "tray.menu.unmount_item",
                    &[("name", &prof.name), ("drive", drive), ("ro", &ro_tag)],
                ));
                let open_item = to_wide(&tf("tray.menu.open_explorer", &[("drive", drive)]));
                let refresh_item = to_wide(t("tray.menu.refresh_cache"));
                unsafe {
                    AppendMenuW(
                        hmenu,
                        MF_STRING | MF_CHECKED,
                        IDM_PROFILE_TOGGLE_BASE + idx,
                        item.as_ptr(),
                    );
                    AppendMenuW(
                        hmenu,
                        MF_STRING,
                        IDM_PROFILE_EXPLORE_BASE + idx,
                        open_item.as_ptr(),
                    );
                    AppendMenuW(
                        hmenu,
                        MF_STRING,
                        IDM_PROFILE_REFRESH_CACHE_BASE + idx,
                        refresh_item.as_ptr(),
                    );
                }
            }
            MountState::Connecting | MountState::Unmounting => {
                let item = to_wide(&format!("{} ({})", prof.name, state.display_label()));
                unsafe {
                    AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, item.as_ptr());
                }
            }
            MountState::Stopped | MountState::Error(_) => {
                let item = to_wide(&tf("tray.menu.mount_item", &[("name", &prof.name)]));
                unsafe {
                    AppendMenuW(
                        hmenu,
                        MF_STRING,
                        IDM_PROFILE_TOGGLE_BASE + idx,
                        item.as_ptr(),
                    );
                }
            }
        }
    }

    if !snap.is_empty() {
        unsafe {
            AppendMenuW(hmenu, MF_SEPARATOR, 0, core::ptr::null());
        }
    }

    let w_settings = to_wide(t("tray.menu.settings"));
    let w_feedback = to_wide(t("tray.menu.feedback"));
    let w_about = to_wide(t("tray.menu.about"));
    let w_startup = to_wide(t("tray.menu.startup"));
    let w_notifs = to_wide(t("tray.menu.notifications"));
    let w_unmount_all = to_wide(t("tray.menu.unmount_all"));
    let w_exit = to_wide(t("tray.menu.exit"));

    let startup_flag = if is_windows_startup_enabled() {
        MF_CHECKED
    } else {
        0
    };
    let notif_flag = if st.manager.notifications_enabled() {
        MF_CHECKED
    } else {
        0
    };

    unsafe {
        AppendMenuW(hmenu, MF_STRING, IDM_OPEN_SETTINGS, w_settings.as_ptr());
        AppendMenuW(hmenu, MF_STRING, IDM_OPEN_FEEDBACK, w_feedback.as_ptr());
        AppendMenuW(hmenu, MF_STRING, IDM_OPEN_ABOUT, w_about.as_ptr());
        AppendMenuW(hmenu, MF_SEPARATOR, 0, core::ptr::null());
        AppendMenuW(
            hmenu,
            MF_STRING | startup_flag,
            IDM_TOGGLE_STARTUP,
            w_startup.as_ptr(),
        );
        AppendMenuW(
            hmenu,
            MF_STRING | notif_flag,
            IDM_TOGGLE_NOTIFICATIONS,
            w_notifs.as_ptr(),
        );
        AppendMenuW(hmenu, MF_SEPARATOR, 0, core::ptr::null());
        AppendMenuW(
            hmenu,
            MF_STRING | if active_cnt == 0 { MF_GRAYED } else { 0 },
            IDM_UNMOUNT_ALL,
            w_unmount_all.as_ptr(),
        );
        AppendMenuW(hmenu, MF_SEPARATOR, 0, core::ptr::null());
        AppendMenuW(hmenu, MF_STRING, IDM_EXIT_APP, w_exit.as_ptr());
    }

    let mut pt = POINT::default();
    unsafe {
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
    }
    let chosen = unsafe {
        TrackPopupMenu(
            hmenu,
            TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_RETURNCMD,
            pt.x,
            pt.y,
            0,
            hwnd,
            core::ptr::null(),
        )
    } as usize;
    unsafe {
        PostMessageW(hwnd, 0, 0, 0); // Standard Win32 tray menu focus-dismissal post
        DestroyMenu(hmenu);
    }

    if chosen != 0 {
        handle_tray_command(hwnd, st, chosen, &snap);
    }
}

fn handle_tray_command(
    _hwnd: isize,
    st: &TrayProcState,
    cmd: usize,
    snap: &[(crate::config::DriveProfile, MountState)],
) {
    let cur_icon = if st.manager.active_mount_count() > 0 {
        st.icon_active
    } else {
        st.icon_idle
    };

    match cmd {
        IDM_OPEN_SETTINGS => {
            show_settings_window(st.manager.clone(), cur_icon);
        }
        IDM_OPEN_FEEDBACK => {
            shell_open(VELOMOUNT_FEEDBACK_URL);
        }
        IDM_OPEN_ABOUT => {
            show_about_window(settings_window_hwnd(), cur_icon);
        }
        IDM_TOGGLE_STARTUP => {
            let next = !is_windows_startup_enabled();
            let _ = set_windows_startup_enabled(next);
            refresh_settings_if_open();
        }
        IDM_TOGGLE_NOTIFICATIONS => {
            let next = !st.manager.notifications_enabled();
            let _ = st.manager.set_notifications_enabled(next);
            refresh_settings_if_open();
        }
        IDM_UNMOUNT_ALL => {
            for (prof, state) in snap {
                if matches!(state, MountState::Mounted { .. }) {
                    st.manager.start_unmount_async(&prof.id);
                }
            }
        }
        IDM_EXIT_APP => {
            unsafe {
                PostQuitMessage(0);
            }
        }
        id if (IDM_PROFILE_TOGGLE_BASE..IDM_PROFILE_EXPLORE_BASE).contains(&id) => {
            let idx = id - IDM_PROFILE_TOGGLE_BASE;
            if let Some((prof, state)) = snap.get(idx) {
                if matches!(state, MountState::Mounted { .. }) {
                    st.manager.start_unmount_async(&prof.id);
                } else if is_winfsp_missing() {
                    prompt_winfsp_install_guide(settings_window_hwnd());
                } else {
                    st.manager.start_mount_async(&prof.id);
                }
            }
        }
        id if (IDM_PROFILE_EXPLORE_BASE..IDM_PROFILE_REFRESH_CACHE_BASE).contains(&id) => {
            let idx = id - IDM_PROFILE_EXPLORE_BASE;
            if let Some((_, MountState::Mounted { drive })) = snap.get(idx) {
                shell_open(&format!("{drive}\\"));
            }
        }
        id if id >= IDM_PROFILE_REFRESH_CACHE_BASE => {
            let idx = id - IDM_PROFILE_REFRESH_CACHE_BASE;
            if let Some((prof, MountState::Mounted { drive })) = snap.get(idx) {
                if st.manager.refresh_profile_caches(&prof.id) {
                    st.manager.push_notice(
                        t("notice.cache_refresh_title"),
                        tf(
                            "notice.cache_refresh_body",
                            &[("name", &prof.name), ("drive", drive)],
                        ),
                        NoticeLevel::Info,
                    );
                }
            }
        }
        _ => {}
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: isize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    catch_wndproc("tray_wnd_proc", || {
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const TrayProcState;

        match msg {
            WM_APP_SHOW_SETTINGS => {
                if !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    let icon = if st.manager.active_mount_count() > 0 {
                        st.icon_active
                    } else {
                        st.icon_idle
                    };
                    show_settings_window(st.manager.clone(), icon);
                }
                0
            }
            WM_APP_MOUNT_UPDATED => {
                if !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    let active = st.manager.active_mount_count();
                    let (icon, tip) = if active > 0 {
                        (
                            st.icon_active,
                            tf("tray.tip.active", &[("count", &active.to_string())]),
                        )
                    } else {
                        (st.icon_idle, String::from(t("tray.tip.idle")))
                    };
                    update_tray_icon(hwnd, icon, &tip, false);
                }
                refresh_settings_if_open();
                0
            }
            WM_APP_NOTIFICATION => {
                if !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    for notice in st.manager.drain_notices() {
                        let flags = match notice.level {
                            NoticeLevel::Info => NIIF_INFO,
                            NoticeLevel::Warning => NIIF_WARNING,
                            NoticeLevel::Error => NIIF_ERROR,
                        };
                        show_tray_balloon(hwnd, TRAY_ICON_ID, &notice.title, &notice.body, flags);
                    }
                }
                0
            }
            WM_APP_TRAY_ICON => {
                if !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    let event = (l_param as u32) & 0xFFFF;
                    match event {
                        WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                            let icon = if st.manager.active_mount_count() > 0 {
                                st.icon_active
                            } else {
                                st.icon_idle
                            };
                            show_settings_window(st.manager.clone(), icon);
                        }
                        WM_RBUTTONUP | WM_CONTEXTMENU => {
                            show_tray_context_menu(hwnd, st);
                        }
                        _ => {}
                    }
                }
                0
            }
            WM_COMMAND => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
            WM_CLOSE => {
                unsafe {
                    PostQuitMessage(0);
                }
                0
            }
            WM_DESTROY => 0,
            _ => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
        }
    })
}
