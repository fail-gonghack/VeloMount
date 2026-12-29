// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Lightweight resident Win32 System Tray host (`Shell_NotifyIconW`).

use core::mem::{size_of, zeroed};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use crate::about_wnd::{close_about_if_open, show_about_window, VELOMOUNT_FEEDBACK_URL};
use crate::activity_log::{close_activity_log_if_open, show_activity_log_window};
use crate::config::NotificationMode;
use crate::disk_cache_wnd::{close_disk_cache_wnd_if_open, show_disk_cache_window};
use crate::drive_icon::icon_index_for_profile;
use crate::fluent_ui::{
    ICON_CLOSE, ICON_FEEDBACK, ICON_FOLDER_OPEN, ICON_HARD_DRIVE, ICON_INFO, ICON_LOCK,
    ICON_SETTINGS, ICON_STOP, ICON_SYNC,
};
use crate::i18n::{t, tf};
use crate::manager::{
    prompt_manage_profile_locks_modal, prompt_show_profile_volumes_modal,
    prompt_tls_certificate_trust, ActivityLevel, MountManager, MountState, NoticeLevel,
};
use crate::popup_menu::{show_fluent_popup_menu, PopupMenuConfig, PopupMenuEntry};
use crate::settings_wnd::{
    close_settings_if_open, pre_translate_settings_message, refresh_settings_if_open,
    settings_window_hwnd, show_settings_window,
};
use crate::win32_ui::{
    catch_wndproc, copy_wide_fixed, create_brand_icon, is_windows_startup_enabled,
    is_winfsp_missing, prompt_winfsp_install_guide, scale_dpi, set_shutdown_block_reason,
    set_windows_startup_enabled, shell_open, show_tray_balloon, to_wide, trim_working_set, CreateWindowExW, DefWindowProcW,
    DestroyIcon, DestroyWindow, DispatchMessageW, GetCursorPos, GetDpiForSystem, GetMessageW,
    GetModuleHandleW, GetWindowLongPtrW, IsDialogMessageW, KillTimer, PostMessageW,
    PostQuitMessage, RegisterClassExW, RegisterWindowMessageW, SetTimer, SetWindowLongPtrW,
    Shell_NotifyIconW, TranslateMessage, GWLP_USERDATA, MSG, NIF_ICON, NIF_MESSAGE, NIF_TIP,
    NIIF_ERROR, NIIF_INFO, NIIF_NOSOUND, NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NIN_BALLOONUSERCLICK,
    NOTIFYICONDATAW, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, POINT, WM_APP_MOUNT_UPDATED,
    WM_APP_NOTIFICATION, WM_APP_SHOW_SETTINGS, WM_APP_TLS_PROMPT, WM_APP_TRAY_ICON, WM_CLOSE,
    WM_COMMAND,
    WM_CONTEXTMENU, WM_DESTROY, WM_ENDSESSION, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_POWERBROADCAST,
    WM_QUERYENDSESSION, WM_RBUTTONUP, WM_TIMER, WNDCLASSEXW,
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
const IDM_OPEN_ACTIVITY_LOG: usize = 4008;
const IDM_OPEN_DISK_CACHE: usize = 4009;
const IDM_PROFILE_TOGGLE_BASE: usize = 4100;
const IDM_PROFILE_EXPLORE_BASE: usize = 4500;
const IDM_PROFILE_REFRESH_CACHE_BASE: usize = 4900;
const IDM_PROFILE_LOCKS_BASE: usize = 5300;
const IDM_PROFILE_VOLUMES_BASE: usize = 5700;
const IDM_PROFILE_CANCEL_WAIT_BASE: usize = 6100;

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
    taskbar_created_msg: u32,
    register_shell_icon: bool,
    last_uploading_count: AtomicUsize,
    shutdown_blocked: AtomicBool,
}

const TIMER_TRAY_UPLOAD_SYNC: usize = 91;

fn sync_shutdown_block_state(hwnd: isize, st: &TrayProcState, pending_uploads: usize) {
    if pending_uploads > 0 {
        let reason = tf(
            "tray.shutdown_block_reason",
            &[("count", &pending_uploads.to_string())],
        );
        set_shutdown_block_reason(hwnd, Some(&reason));
        st.shutdown_blocked.store(true, Ordering::Release);
    } else if st.shutdown_blocked.swap(false, Ordering::AcqRel) {
        set_shutdown_block_reason(hwnd, None);
    }
}

fn compute_tray_icon_and_tip(st: &TrayProcState) -> (isize, String) {
    let active = st.manager.active_mount_count();
    if active > 0 {
        let uploading = st.manager.total_pending_uploads();
        let tip = if uploading > 0 {
            tf(
                "tray.tip.active_uploading",
                &[
                    ("count", &active.to_string()),
                    ("uploading", &uploading.to_string()),
                ],
            )
        } else {
            tf("tray.tip.active", &[("count", &active.to_string())])
        };
        (st.icon_active, tip)
    } else {
        (st.icon_idle, String::from(t("tray.tip.idle")))
    }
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

        let taskbar_created_w = to_wide("TaskbarCreated");
        let taskbar_created_msg = unsafe { RegisterWindowMessageW(taskbar_created_w.as_ptr()) };

        let proc_state = Box::into_raw(Box::new(TrayProcState {
            manager: manager.clone(),
            icon_idle,
            icon_active,
            taskbar_created_msg,
            register_shell_icon,
            last_uploading_count: AtomicUsize::new(0),
            shutdown_blocked: AtomicBool::new(false),
        }));
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, proc_state as isize);
            if register_shell_icon {
                SetTimer(hwnd, TIMER_TRAY_UPLOAD_SYNC, 1500, core::ptr::null());
            }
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
            // Trigger auto-mount profiles in the background (non-interactive: never block on modal popups)
            for (prof, _) in self.manager.snapshot() {
                if prof.auto_mount {
                    self.manager.start_mount_background_async(&prof.id);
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
            if settings_h != 0 {
                if pre_translate_settings_message(settings_h, &msg) {
                    continue;
                }
                if unsafe { IsDialogMessageW(settings_h, &mut msg) } != 0 {
                    continue;
                }
            }
            unsafe {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    pub fn shutdown(&self, remove_shell_icon: bool) {
        close_disk_cache_wnd_if_open();
        close_activity_log_if_open();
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
            set_shutdown_block_reason(self.hwnd, None);
            unsafe {
                KillTimer(self.hwnd, TIMER_TRAY_UPLOAD_SYNC);
            }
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
    let snap = st.manager.snapshot();
    let active_cnt = st.manager.active_mount_count();
    let total_uploading = st.manager.total_pending_uploads();
    let header_text = if total_uploading > 0 {
        tf(
            "tray.menu.header_uploading",
            &[
                ("count", &active_cnt.to_string()),
                ("uploading", &total_uploading.to_string()),
            ],
        )
    } else {
        tf("tray.menu.header", &[("count", &active_cnt.to_string())])
    };

    let mut entries = Vec::with_capacity(snap.len() * 3 + 12);
    entries.push(PopupMenuEntry::Header { label: header_text });
    entries.push(PopupMenuEntry::Separator);

    for (idx, (prof, state)) in snap.iter().enumerate().take(50) {
        let proto_icon = icon_index_for_profile(prof);
        match state {
            MountState::Mounted { drive } => {
                let ro_tag = if prof.read_only {
                    format!(" [{}]", t("common.read_only_tag"))
                } else {
                    String::new()
                };
                entries.push(
                    PopupMenuEntry::item(
                        IDM_PROFILE_TOGGLE_BASE + idx,
                        tf(
                            "tray.menu.unmount_item",
                            &[("name", &prof.name), ("drive", drive), ("ro", &ro_tag)],
                        ),
                    )
                    .with_protocol_icon(proto_icon)
                    .with_checked(true),
                );
                entries.push(
                    PopupMenuEntry::item(
                        IDM_PROFILE_EXPLORE_BASE + idx,
                        tf("tray.menu.open_explorer", &[("drive", drive)]),
                    )
                    .with_icon(ICON_FOLDER_OPEN),
                );
                entries.push(
                    PopupMenuEntry::item(
                        IDM_PROFILE_REFRESH_CACHE_BASE + idx,
                        t("tray.menu.refresh_cache"),
                    )
                    .with_icon(ICON_SYNC),
                );
                entries.push(
                    PopupMenuEntry::item(
                        IDM_PROFILE_VOLUMES_BASE + idx,
                        t("tray.menu.volume_info"),
                    )
                    .with_icon(ICON_HARD_DRIVE),
                );
                if prof.file_lock_enabled {
                    let lock_cnt = st.manager.profile_active_locks(&prof.id).len();
                    entries.push(
                        PopupMenuEntry::item(
                            IDM_PROFILE_LOCKS_BASE + idx,
                            tf(
                                "tray.menu.manage_locks",
                                &[("count", &lock_cnt.to_string())],
                            ),
                        )
                        .with_icon(ICON_LOCK),
                    );
                }
                let pending_up = st.manager.profile_pending_uploads(&prof.id);
                if pending_up > 0 {
                    entries.push(
                        PopupMenuEntry::item(
                            0,
                            tf(
                                "tray.menu.uploading_item",
                                &[("count", &pending_up.to_string())],
                            ),
                        )
                        .with_enabled(false),
                    );
                }
            }
            MountState::Waiting { .. } => {
                let st_label = state.display_label();
                entries.push(
                    PopupMenuEntry::item(
                        IDM_PROFILE_TOGGLE_BASE + idx,
                        tf(
                            "tray.menu.waiting_item",
                            &[("name", &prof.name), ("state", st_label.as_str())],
                        ),
                    )
                    .with_protocol_icon(proto_icon),
                );
                entries.push(
                    PopupMenuEntry::item(
                        IDM_PROFILE_CANCEL_WAIT_BASE + idx,
                        t("tray.menu.cancel_wait"),
                    )
                    .with_icon(ICON_CLOSE),
                );
            }
            MountState::Connecting | MountState::Unmounting => {
                entries.push(
                    PopupMenuEntry::item(0, format!("{} ({})", prof.name, state.display_label()))
                        .with_protocol_icon(proto_icon)
                        .with_enabled(false),
                );
            }
            MountState::Stopped | MountState::Error(_) => {
                entries.push(
                    PopupMenuEntry::item(
                        IDM_PROFILE_TOGGLE_BASE + idx,
                        tf("tray.menu.mount_item", &[("name", &prof.name)]),
                    )
                    .with_protocol_icon(proto_icon),
                );
            }
        }
    }

    if !snap.is_empty() {
        entries.push(PopupMenuEntry::Separator);
    }

    entries.push(
        PopupMenuEntry::item(IDM_OPEN_SETTINGS, t("tray.menu.settings")).with_icon(ICON_SETTINGS),
    );
    entries.push(
        PopupMenuEntry::item(IDM_OPEN_DISK_CACHE, t("tray.menu.disk_cache"))
            .with_icon(ICON_HARD_DRIVE),
    );
    entries.push(
        PopupMenuEntry::item(IDM_OPEN_ACTIVITY_LOG, t("tray.menu.activity_log"))
            .with_icon(ICON_SYNC),
    );
    entries.push(
        PopupMenuEntry::item(IDM_OPEN_FEEDBACK, t("tray.menu.feedback")).with_icon(ICON_FEEDBACK),
    );
    entries.push(PopupMenuEntry::item(IDM_OPEN_ABOUT, t("tray.menu.about")).with_icon(ICON_INFO));
    entries.push(PopupMenuEntry::Separator);
    entries.push(
        PopupMenuEntry::item(IDM_TOGGLE_STARTUP, t("tray.menu.startup"))
            .with_checked(is_windows_startup_enabled()),
    );
    let notif_mode = st.manager.notification_mode();
    let notif_label = match notif_mode {
        NotificationMode::Off => t("tray.menu.notif_off"),
        NotificationMode::ErrorsOnly => t("tray.menu.notif_errors"),
        NotificationMode::All => t("tray.menu.notif_all"),
    };
    entries.push(
        PopupMenuEntry::item(IDM_TOGGLE_NOTIFICATIONS, notif_label)
            .with_checked(notif_mode != NotificationMode::Off),
    );
    entries.push(PopupMenuEntry::Separator);
    let has_waiting = snap
        .iter()
        .any(|(_, s)| matches!(s, MountState::Waiting { .. }));
    entries.push(
        PopupMenuEntry::item(IDM_UNMOUNT_ALL, t("tray.menu.unmount_all"))
            .with_icon(ICON_STOP)
            .with_enabled(active_cnt > 0 || has_waiting),
    );
    entries.push(PopupMenuEntry::Separator);
    entries.push(
        PopupMenuEntry::item(IDM_EXIT_APP, t("tray.menu.exit"))
            .with_icon(ICON_CLOSE)
            .with_danger(true),
    );

    let mut pt = POINT::default();
    let dpi = unsafe {
        GetCursorPos(&mut pt);
        GetDpiForSystem().max(96)
    };
    let chosen = show_fluent_popup_menu(
        hwnd,
        pt,
        &entries,
        PopupMenuConfig {
            min_width_px: scale_dpi(244, dpi),
            align_bottom: true,
        },
        dpi,
    );
    unsafe {
        PostMessageW(hwnd, 0, 0, 0);
    }

    if let Some(cmd) = chosen.filter(|&c| c != 0) {
        handle_tray_command(hwnd, st, cmd, &snap);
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
        IDM_OPEN_DISK_CACHE => {
            show_disk_cache_window(st.manager.clone(), settings_window_hwnd(), cur_icon);
        }
        IDM_OPEN_ACTIVITY_LOG => {
            show_activity_log_window(st.manager.clone(), settings_window_hwnd(), cur_icon);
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
            let next = st.manager.notification_mode().cycle_next();
            let _ = st.manager.set_notification_mode(next);
            refresh_settings_if_open();
        }
        IDM_UNMOUNT_ALL => {
            st.manager.disconnect_all_mounted_async();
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
        id if (IDM_PROFILE_REFRESH_CACHE_BASE..IDM_PROFILE_LOCKS_BASE).contains(&id) => {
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
        id if (IDM_PROFILE_LOCKS_BASE..IDM_PROFILE_VOLUMES_BASE).contains(&id) => {
            let idx = id - IDM_PROFILE_LOCKS_BASE;
            if let Some((prof, MountState::Mounted { .. })) = snap.get(idx) {
                let _ = prompt_manage_profile_locks_modal(
                    settings_window_hwnd(),
                    &st.manager,
                    &prof.id,
                    &prof.name,
                );
            }
        }
        id if (IDM_PROFILE_VOLUMES_BASE..IDM_PROFILE_CANCEL_WAIT_BASE).contains(&id) => {
            let idx = id - IDM_PROFILE_VOLUMES_BASE;
            if let Some((prof, MountState::Mounted { drive })) = snap.get(idx) {
                prompt_show_profile_volumes_modal(
                    settings_window_hwnd(),
                    &st.manager,
                    &prof.id,
                    &prof.name,
                    drive,
                );
            }
        }
        id if id >= IDM_PROFILE_CANCEL_WAIT_BASE => {
            let idx = id - IDM_PROFILE_CANCEL_WAIT_BASE;
            if let Some((prof, MountState::Waiting { .. })) = snap.get(idx) {
                st.manager.cancel_pending_auto_mount(&prof.id);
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
                    let cur_up = st.manager.total_pending_uploads();
                    st.last_uploading_count.store(cur_up, Ordering::Relaxed);
                    sync_shutdown_block_state(hwnd, st, cur_up);
                    if st.register_shell_icon {
                        let (icon, tip) = compute_tray_icon_and_tip(st);
                        update_tray_icon(hwnd, icon, &tip, false);
                    }
                }
                refresh_settings_if_open();
                0
            }
            WM_TIMER => {
                if !ptr.is_null() && w_param == TIMER_TRAY_UPLOAD_SYNC {
                    let st = unsafe { &*ptr };
                    let cur_up = st.manager.total_pending_uploads();
                    let prev_up = st.last_uploading_count.swap(cur_up, Ordering::Relaxed);
                    if prev_up != cur_up {
                        sync_shutdown_block_state(hwnd, st, cur_up);
                        if st.register_shell_icon {
                            let (icon, tip) = compute_tray_icon_and_tip(st);
                            update_tray_icon(hwnd, icon, &tip, false);
                        }
                    }
                }
                0
            }
            WM_APP_NOTIFICATION => {
                if !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    for notice in st.manager.drain_notices() {
                        let flags = match notice.level {
                            NoticeLevel::Info => NIIF_INFO | NIIF_NOSOUND,
                            NoticeLevel::Warning => NIIF_WARNING,
                            NoticeLevel::Error => NIIF_ERROR,
                        };
                        st.manager.set_last_notice_url(notice.action_url);
                        show_tray_balloon(hwnd, TRAY_ICON_ID, &notice.title, &notice.body, flags);
                    }
                }
                0
            }
            WM_APP_TLS_PROMPT => {
                if !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    for prompt in st.manager.drain_tls_prompts() {
                        let owner = {
                            let sh = settings_window_hwnd();
                            if sh != 0 { sh } else { hwnd }
                        };
                        match prompt_tls_certificate_trust(owner, &prompt.rejection) {
                            Ok(true) => {
                                let port_s = prompt.rejection.port.to_string();
                                st.manager.record_activity(
                                    ActivityLevel::Info,
                                    prompt.profile_name.clone(),
                                    tf(
                                        "alog.ev.tls_pinned",
                                        &[
                                            ("host", prompt.rejection.host.as_str()),
                                            ("port", port_s.as_str()),
                                            ("sha256", prompt.rejection.actual_sha256.as_str()),
                                        ],
                                    ),
                                );
                                st.manager.start_mount_async(&prompt.profile_id);
                            }
                            Ok(false) => {
                                st.manager.record_activity(
                                    ActivityLevel::Warning,
                                    prompt.profile_name.clone(),
                                    t("tls.err.user_declined"),
                                );
                            }
                            Err(save_err) => {
                                st.manager.push_notice(
                                    t("notice.mount_fail_title"),
                                    save_err,
                                    NoticeLevel::Error,
                                );
                            }
                        }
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
                        NIN_BALLOONUSERCLICK => {
                            if let Some(url) = st.manager.take_last_notice_url() {
                                shell_open(&url);
                            }
                        }
                        _ => {}
                    }
                }
                0
            }
            WM_COMMAND => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
            WM_QUERYENDSESSION => {
                if !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    let pending = st.manager.total_pending_uploads();
                    if pending > 0 {
                        sync_shutdown_block_state(hwnd, st, pending);
                        return 0;
                    }
                }
                1
            }
            WM_ENDSESSION => {
                if w_param != 0 && !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    st.manager.unmount_all_blocking();
                    set_shutdown_block_reason(hwnd, None);
                }
                0
            }
            WM_POWERBROADCAST => {
                if !ptr.is_null()
                    && (w_param == PBT_APMRESUMEAUTOMATIC || w_param == PBT_APMRESUMESUSPEND)
                {
                    let mgr = unsafe { &*ptr }.manager.clone();
                    let _ = std::thread::Builder::new()
                        .name(String::from("velomount-power-resume"))
                        .spawn(move || {
                            let _ = mgr.try_recover_disk_cache();
                            let refreshed = mgr.refresh_all_mounted_caches();
                            if refreshed > 0 {
                                mgr.record_activity(
                                    ActivityLevel::Info,
                                    t("alog.source_system"),
                                    tf(
                                        "alog.ev.power_resume",
                                        &[("count", &refreshed.to_string())],
                                    ),
                                );
                            }
                        });
                }
                1
            }
            WM_CLOSE => {
                unsafe {
                    PostQuitMessage(0);
                }
                0
            }
            WM_DESTROY => 0,
            _ => {
                if !ptr.is_null() {
                    let st = unsafe { &*ptr };
                    if st.taskbar_created_msg != 0 && msg == st.taskbar_created_msg {
                        let (icon, tip) = compute_tray_icon_and_tip(st);
                        update_tray_icon(hwnd, icon, &tip, true);
                        return 0;
                    }
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
        }
    })
}
