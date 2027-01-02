// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! VeloMount lightweight Win32 System Tray & On-Demand Settings GUI executable.
//!
//! Usage:
//!   velomount.exe                # Start and open main Dashboard window (stays in tray when closed)
//!   velomount.exe --minimized    # Start quietly in system tray (used by Windows logon auto-start)
//!   velomount.exe --settings     # Start (or focus existing instance) and open Dashboard window
//!   velomount.exe --quit         # Gracefully unmount all drives and exit running tray instance
//!   velomount.exe --self-test    # Automated E2E verification of DPAPI, Tray, On-Demand GUI, About FLOSS notice, and live mount

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod about_wnd;
mod activity_log;
mod config;
mod disk_cache_wnd;
mod drive_icon;
mod fluent_ui;
mod i18n;
mod manager;
mod popup_menu;
mod remote_browser;
mod settings_wnd;
mod tray;
mod win32_ui;

use std::fs;
use std::path::PathBuf;

use about_wnd::{
    about_floss_notice_control_hwnd, about_window_hwnd, close_about_if_open, show_about_window,
    WINFSP_FLOSS_NOTICE,
};
use activity_log::{
    activity_log_window_hwnd, close_activity_log_if_open, show_activity_log_window,
};
use config::{AppConfig, DriveMountMode, DriveProfile, NotificationMode, ProfileBackendKind};
use disk_cache_wnd::{
    close_disk_cache_wnd_if_open, disk_cache_window_hwnd, show_disk_cache_window,
};
use manager::{test_profile_connection, MountManager};
use settings_wnd::{close_settings_if_open, settings_window_hwnd, show_settings_window};
use tray::{TrayHost, TRAY_HOST_CLASS_NAME};
use win32_ui::{
    current_working_set_mib, ensure_startup_minimized_flag, get_control_text,
    init_modern_visual_styles_and_dpi, to_wide, CloseHandle, CreateMutexW, DispatchMessageW,
    FindWindowW, GetDriveTypeW, GetLastError, PeekMessageW, PostMessageW, TranslateMessage,
    DRIVE_FIXED, DRIVE_REMOTE, ERROR_ALREADY_EXISTS, MSG, WM_APP_SHOW_SETTINGS, WM_CLOSE, WM_QUIT,
};

fn pump_pending_messages() {
    let mut msg = MSG::default();
    for _ in 0..64 {
        let has = unsafe { PeekMessageW(&mut msg, 0, 0, 0, 1) }; // PM_REMOVE = 1
        if has == 0 {
            break;
        }
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

/// Automated E2E verification of `velomount-app`:
/// 1. DPAPI credential encryption & zero-plaintext JSON persistence
/// 2. Win32 TrayHost creation & baseline resident memory measurement
/// 3. On-demand Settings window creation (`CreateWindowExW`) + `About` dialog WinFsp FLOSS notice check
/// 4. Live `WinFsp.Net` drive mount via `MountManager` while Settings window is open
/// 5. Closing/destroying `About` and `Settings` windows (`DestroyWindow`) -> verifying `HWND == 0`
///    and confirming the mounted drive continues serving files seamlessly in tray-only mode!
/// 6. Clean `TrayHost::shutdown` unmounting all drives and freeing handles.
fn run_self_test() -> Result<(), String> {
    println!("=== VeloMount Phase 3B (velomount-app) Tray & On-Demand GUI Self-Test ===");
    init_modern_visual_styles_and_dpi();

    // 1. DPAPI credential encryption check
    let mut sftp_prof = DriveProfile {
        name: String::from("DPAPI Security Test"),
        ..DriveProfile::default()
    };
    sftp_prof.set_secret_plaintext("MySftpSecret#2026")?;
    let tmp_dir = std::env::temp_dir().join(format!(
        "velomount_app_e2e_{}",
        velomount_core::winfsp_dl::now_filetime()
    ));
    let backing_dir = tmp_dir.join("backing");
    fs::create_dir_all(&backing_dir).map_err(|e| e.to_string())?;
    fs::write(backing_dir.join("TrayHello.txt"), b"Mounted from VeloMount Tray!").map_err(|e| e.to_string())?;

    let cfg_path = tmp_dir.join("profiles.json");
    AppConfig {
        profiles: vec![sftp_prof],
        notifications_enabled: true,
        ..AppConfig::default()
    }
    .save_to(&cfg_path)?;
    let raw_json = fs::read_to_string(&cfg_path).map_err(|e| e.to_string())?;
    assert!(
        !raw_json.contains("MySftpSecret"),
        "DPAPI violation: plaintext leaked in JSON!"
    );
    let reloaded = AppConfig::load_from(&cfg_path)?;
    assert_eq!(
        reloaded.profiles[0]
            .decrypt_secret()?
            .unwrap()
            .expose(),
        "MySftpSecret#2026"
    );
    println!("[1/7] Verified Windows DPAPI secret encryption & zero-plaintext JSON persistence");

    let icon_count = drive_icon::embedded_icon_count();
    if icon_count < drive_icon::EMBEDDED_ICON_TOTAL {
        return Err(format!(
            "velomount.exe must embed {} multi-size .ico resources (app + 12 protocol drive icons), found {icon_count}",
            drive_icon::EMBEDDED_ICON_TOTAL
        ));
    }
    let embedded_icon = drive_icon::resolve_current_exe_icon_spec_at(drive_icon::ICON_IDX_GDRIVE)
        .ok_or_else(|| String::from("velomount.exe missing embedded drive icon resource"))?;
    println!("[1b/7] Verified {icon_count} embedded multi-size .ico resources (app + 12 brand drive icons, e.g. {embedded_icon})");

    // 2. Create MountManager + TrayHost (never touches user's real %APPDATA% profiles.json)
    let live_prof = DriveProfile {
        id: String::from("tray-e2e-local"),
        name: String::from("트레이 테스트 드라이브"),
        backend_kind: ProfileBackendKind::LocalFolder,
        local_backing_path: backing_dir.to_string_lossy().into_owned(),
        local_staged_mode: true,
        ..DriveProfile::default()
    };

    let ro_prof = DriveProfile {
        id: String::from("tray-e2e-readonly"),
        name: String::from("읽기 전용 테스트 드라이브"),
        backend_kind: ProfileBackendKind::LocalFolder,
        local_backing_path: backing_dir.to_string_lossy().into_owned(),
        read_only: true,
        ..DriveProfile::default()
    };

    let disk_prof = DriveProfile {
        id: String::from("tray-e2e-local-disk"),
        name: String::from("로컬 디스크 모드 테스트"),
        backend_kind: ProfileBackendKind::LocalFolder,
        mount_mode: DriveMountMode::LocalDisk,
        local_backing_path: backing_dir.to_string_lossy().into_owned(),
        ..DriveProfile::default()
    };

    let manager = MountManager::new_in_memory(AppConfig {
        profiles: vec![live_prof.clone(), ro_prof.clone(), disk_prof.clone()],
        notifications_enabled: true,
        notification_mode: Some(NotificationMode::All),
        ..AppConfig::default()
    });
    let tray = TrayHost::create(manager.clone(), true)?;
    pump_pending_messages();
    let idle_tray_mib = current_working_set_mib();
    assert_eq!(settings_window_hwnd(), 0, "Settings window must NOT exist before user opens it");
    println!(
        "[2/6] Initialized Win32 System Tray host (idle resident Working Set = {idle_tray_mib:.1} MiB, Settings HWND = 0)"
    );

    // Verify notification queue + balloon dispatch does not block or crash
    manager.push_notice(
        "VeloMount Self-Test",
        "Phase 4 tray balloon dispatch check",
        manager::NoticeLevel::Info,
    );
    pump_pending_messages();
    assert!(manager.drain_notices().is_empty(), "tray loop should drain posted balloon notices");

    let test_res = (|| -> Result<(), String> {
        // 3. Open Settings Window on demand + Open About Dialog & verify FLOSS notice text!
        let settings_h = show_settings_window(manager.clone(), tray.icon_idle);
        pump_pending_messages();
        assert_ne!(settings_h, 0);
        assert_eq!(settings_window_hwnd(), settings_h);

        let about_h = show_about_window(settings_h, tray.icon_idle);
        pump_pending_messages();
        assert_ne!(about_h, 0);
        let notice_ctrl = about_floss_notice_control_hwnd();
        assert_ne!(notice_ctrl, 0);
        let rendered_notice = get_control_text(notice_ctrl);
        assert!(
            rendered_notice.contains(WINFSP_FLOSS_NOTICE),
            "About dialog missing mandatory WinFsp FLOSS notice! Got: {rendered_notice}"
        );
        println!("[3/6] Verified on-demand Settings & About windows + mandatory WinFsp FLOSS copyright notice");

        // 4. Live i18n switching + Connection test + Mount drive + Cache Refresh check
        i18n::set_language_preference("en");
        about_wnd::refresh_about_if_open();
        settings_wnd::refresh_settings_if_open();
        pump_pending_messages();
        let conn_en = test_profile_connection(&live_prof)?;
        assert!(conn_en.dialog_body.contains("Connected!"));
        assert!(get_control_text(notice_ctrl).contains(WINFSP_FLOSS_NOTICE));

        i18n::set_language_preference("zh-CN");
        about_wnd::refresh_about_if_open();
        settings_wnd::refresh_settings_if_open();
        pump_pending_messages();
        let conn_zh = test_profile_connection(&live_prof)?;
        assert!(conn_zh.dialog_body.contains("连接成功！"));
        assert!(get_control_text(notice_ctrl).contains(WINFSP_FLOSS_NOTICE));

        i18n::set_language_preference("zh-TW");
        about_wnd::refresh_about_if_open();
        settings_wnd::refresh_settings_if_open();
        pump_pending_messages();
        let conn_zh_tw = test_profile_connection(&live_prof)?;
        assert!(conn_zh_tw.dialog_body.contains("連線成功！"));
        assert!(get_control_text(notice_ctrl).contains(WINFSP_FLOSS_NOTICE));

        i18n::set_language_preference("ja");
        about_wnd::refresh_about_if_open();
        settings_wnd::refresh_settings_if_open();
        pump_pending_messages();
        let conn_ja = test_profile_connection(&live_prof)?;
        assert!(conn_ja.dialog_body.contains("接続に成功しました！"));
        assert!(get_control_text(notice_ctrl).contains(WINFSP_FLOSS_NOTICE));

        i18n::set_language_preference("ko");
        about_wnd::refresh_about_if_open();
        settings_wnd::refresh_settings_if_open();
        pump_pending_messages();
        let conn_ko = test_profile_connection(&live_prof)?;
        assert!(conn_ko.dialog_body.contains("연결 성공!"));
        assert!(get_control_text(notice_ctrl).contains(WINFSP_FLOSS_NOTICE));

        let drive = manager.mount_blocking(&live_prof.id)?;
        pump_pending_messages();
        let net_root_w = to_wide(&format!("{drive}\\"));
        let net_dtype = unsafe { GetDriveTypeW(net_root_w.as_ptr()) };
        assert_eq!(
            net_dtype, DRIVE_REMOTE,
            "Network mount mode must present as DRIVE_REMOTE (4), got {net_dtype}"
        );
        let mounted_root = PathBuf::from(format!("{drive}\\"));
        let txt = fs::read_to_string(mounted_root.join("TrayHello.txt")).map_err(|e| e.to_string())?;
        assert_eq!(txt, "Mounted from VeloMount Tray!");

        // Simulate out-of-band remote file addition and verify `refresh_profile_caches` surfaces it immediately
        fs::write(backing_dir.join("RemoteOutOfBand.txt"), b"Fresh remote update!")
            .map_err(|e| e.to_string())?;
        assert!(
            manager.refresh_profile_caches(&live_prof.id),
            "refresh_profile_caches must succeed for mounted profile"
        );
        let refreshed_txt = fs::read_to_string(mounted_root.join("RemoteOutOfBand.txt"))
            .map_err(|e| e.to_string())?;
        assert_eq!(refreshed_txt, "Fresh remote update!");
        println!("[4/7] Verified pre-mount Connection Test, live mount '{drive}\\', and Tray Cache Refresh");

        // 5. Open & close Activity Log + Disk Cache + About & Settings -> verify all HWNDs destroyed to 0 while drive stays alive!
        let alog_h = show_activity_log_window(manager.clone(), settings_h, tray.icon_idle);
        let dcache_h = show_disk_cache_window(manager.clone(), settings_h, tray.icon_idle);
        pump_pending_messages();
        assert_ne!(alog_h, 0);
        assert_ne!(dcache_h, 0);
        assert!(
            !manager.activity_log_snapshot().is_empty(),
            "activity log must record live mount events"
        );
        let t_snap = manager
            .profile_transfer_snapshot(&live_prof.id)
            .expect("mounted profile must expose transfer telemetry snapshot");
        assert!(
            t_snap.total_read_bytes > 0,
            "live read on mounted drive must increment transfer read counter"
        );

        close_disk_cache_wnd_if_open();
        close_activity_log_if_open();
        close_about_if_open();
        close_settings_if_open();
        pump_pending_messages();
        assert_eq!(
            disk_cache_window_hwnd(),
            0,
            "Disk Cache window must be destroyed on close"
        );
        assert_eq!(activity_log_window_hwnd(), 0, "Activity Log window must be destroyed on close");
        assert_eq!(about_window_hwnd(), 0, "About window must be destroyed on close");
        assert_eq!(settings_window_hwnd(), 0, "Settings window must be destroyed on close");

        // Write a new file while running purely in headless Tray-only mode!
        fs::write(
            mounted_root.join("WrittenWhileGuiClosed.txt"),
            b"Background tray engine still active!",
        )
        .map_err(|e| e.to_string())?;
        assert_eq!(
            fs::read_to_string(mounted_root.join("WrittenWhileGuiClosed.txt"))
                .map_err(|e| e.to_string())?,
            "Background tray engine still active!"
        );
        let post_close_mib = current_working_set_mib();
        println!(
            "[5/7] Destroyed Settings & About windows (HWNDs = 0, Working Set = {post_close_mib:.1} MiB); mounted drive '{drive}\\' stayed active!"
        );

        // 6. Mount the second Read-Only profile and verify writes/deletes are blocked by WinFsp + VeloVfs!
        let ro_drive = manager.mount_blocking(&ro_prof.id)?;
        let ro_root = PathBuf::from(format!("{ro_drive}\\"));
        assert_eq!(
            fs::read_to_string(ro_root.join("TrayHello.txt")).map_err(|e| e.to_string())?,
            "Mounted from VeloMount Tray!"
        );
        assert!(
            fs::write(ro_root.join("ShouldBeBlocked.txt"), b"blocked").is_err(),
            "read-only mount must reject file creation/writes"
        );
        assert!(
            fs::remove_file(ro_root.join("TrayHello.txt")).is_err(),
            "read-only mount must reject file deletion"
        );
        println!(
            "[6/8] Mounted Read-Only drive '{ro_drive}\\' and verified reads succeed while writes & deletes are blocked"
        );

        // 7. Mount the third LocalDisk (`WinFsp.Disk`) profile and verify DRIVE_FIXED + I/O + $RECYCLE.BIN guard!
        let disk_drive = manager.mount_blocking(&disk_prof.id)?;
        let disk_root_str = format!("{disk_drive}\\");
        let disk_root_w = to_wide(&disk_root_str);
        let disk_dtype = unsafe { GetDriveTypeW(disk_root_w.as_ptr()) };
        assert_eq!(
            disk_dtype, DRIVE_FIXED,
            "LocalDisk mount mode must present as DRIVE_FIXED (3), got {disk_dtype}"
        );
        let disk_root = PathBuf::from(&disk_root_str);
        assert_eq!(
            fs::read_to_string(disk_root.join("TrayHello.txt")).map_err(|e| e.to_string())?,
            "Mounted from VeloMount Tray!"
        );
        fs::write(disk_root.join("LocalDiskWrite.txt"), b"WinFsp.Disk OK!")
            .map_err(|e| e.to_string())?;
        assert_eq!(
            fs::read_to_string(disk_root.join("LocalDiskWrite.txt")).map_err(|e| e.to_string())?,
            "WinFsp.Disk OK!"
        );
        assert!(
            fs::create_dir(disk_root.join("$RECYCLE.BIN")).is_err(),
            "LocalDisk mount must block creating /$RECYCLE.BIN on remote storage"
        );
        assert!(
            fs::create_dir(disk_root.join("System Volume Information")).is_err(),
            "LocalDisk mount must block creating /System Volume Information on remote storage"
        );
        println!(
            "[7/8] Mounted LocalDisk drive '{disk_drive}\\' (DRIVE_FIXED), verified R/W and blocked $RECYCLE.BIN / System Volume Information"
        );
        Ok(())
    })();

    // 8. Clean shutdown (flushes staged write to backing_dir, unmounts drive, deletes tray icon)
    tray.shutdown(true);
    pump_pending_messages();

    if test_res.is_ok() {
        let flushed = fs::read_to_string(backing_dir.join("WrittenWhileGuiClosed.txt"))
            .map_err(|e| e.to_string())?;
        assert_eq!(flushed, "Background tray engine still active!");
        println!("[8/8] Flushed staged writes, unmounted all drives, and removed tray icon cleanly!");
    }

    let _ = fs::remove_dir_all(&tmp_dir);
    test_res?;
    println!("=== ALL PHASE 3B TRAY & ON-DEMAND GUI TESTS PASSED! ===");
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--self-test") {
        if let Err(e) = run_self_test() {
            eprintln!("SELF-TEST FAILED: {e}");
            std::process::exit(1);
        }
        return;
    }

    if args.iter().any(|a| a == "--quit") {
        let cls_w = to_wide(TRAY_HOST_CLASS_NAME);
        let existing_hwnd = unsafe { FindWindowW(cls_w.as_ptr(), core::ptr::null()) };
        if existing_hwnd != 0 {
            unsafe {
                PostMessageW(existing_hwnd, WM_CLOSE, 0, 0);
                PostMessageW(existing_hwnd, WM_QUIT, 0, 0);
            }
        }
        return;
    }

    let start_minimized = args.iter().any(|a| a == "--minimized" || a == "--tray");
    let open_settings = !start_minimized || args.iter().any(|a| a == "--settings");

    // Single-instance check: if another VeloMount tray instance is running, pop open its Dashboard window
    // unless launched silently via `--minimized` (e.g. duplicate Windows startup trigger).
    let mutex_name = to_wide("Local\\VeloMount_Tray_Singleton");
    let mutex_handle = unsafe { CreateMutexW(core::ptr::null(), 0, mutex_name.as_ptr()) };
    if mutex_handle != 0 && unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        if open_settings {
            let cls_w = to_wide(TRAY_HOST_CLASS_NAME);
            let existing_hwnd = unsafe { FindWindowW(cls_w.as_ptr(), core::ptr::null()) };
            if existing_hwnd != 0 {
                unsafe {
                    PostMessageW(existing_hwnd, WM_APP_SHOW_SETTINGS, 0, 0);
                }
            }
        }
        unsafe {
            CloseHandle(mutex_handle);
        }
        return;
    }

    init_modern_visual_styles_and_dpi();
    // Self-heal any orphaned Explorer drive icon/label registrations left if a prior run crashed.
    let _ = drive_icon::cleanup_stale_drive_icons();
    let _ = drive_icon::cleanup_stale_drive_labels();
    // Ensure pre-v0.1.3 Windows startup entries pass `--minimized` so logon stays unobtrusive.
    ensure_startup_minimized_flag();

    let cfg = AppConfig::load_default();
    i18n::set_language_preference(&cfg.language);
    let manager = MountManager::new(cfg);

    match TrayHost::create(manager, true) {
        Ok(tray) => {
            tray.run_message_loop(open_settings);
            tray.shutdown(true);
        }
        Err(e) => {
            eprintln!("VeloMount initialization failed: {e}");
            std::process::exit(1);
        }
    }

    if mutex_handle != 0 {
        unsafe {
            CloseHandle(mutex_handle);
        }
    }
}
