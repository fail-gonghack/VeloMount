// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Smart URI/UNC address auto-parser, automatic profile display-name generator,
//! and asynchronous Windows 11 Fluent `Select Remote Folder` modal dialog.

use core::mem::{size_of, zeroed};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};

use crate::config::{DriveProfile, FtpSecurityKind, ProfileBackendKind};
use crate::fluent_ui::{
    apply_win11_window_theme, backend_visual_spec, compute_scrollbar_thumb_rect, pt_in_rect, rect,
    rect_dpi, ButtonStyle, Color, FluentCanvas, FluentFonts, FluentPalette, ICON_BACK,
    ICON_FOLDER_OPEN, ICON_SYNC,
};
use crate::i18n::{t, tf};
use crate::manager::{
    connect_remote_dir_session_detailed, is_promptable_tls_rejection,
    prompt_tls_certificate_trust, RemoteDirSession,
};
use crate::win32_ui::{
    catch_wndproc, scale_dpi, to_wide, AdjustWindowRectEx, BeginPaint, CreateWindowExW,
    DefWindowProcW, DestroyWindow, DispatchMessageW, EnableWindow, EndPaint, GetClientRect,
    GetDpiForSystem, GetDpiForWindow, GetMessageW, GetModuleHandleW, GetSystemMetrics,
    GetWindowLongPtrW, InvalidateRect, IsWindow, KillTimer, LoadCursorW, PostMessageW,
    PostQuitMessage, RegisterClassExW, ReleaseCapture, SetCapture, SetCursor, SetFocus,
    SetForegroundWindow,
    SetTimer, SetWindowLongPtrW, ShowWindow, TrackMouseEvent, TranslateMessage, UpdateWindow,
    DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, GWLP_USERDATA,
    IDC_ARROW, IDC_HAND, MSG, PAINTSTRUCT, RECT, SW_SHOW, TME_LEAVE, TRACKMOUSEEVENT, VK_DOWN,
    VK_END, VK_ESCAPE, VK_HOME, VK_NEXT, VK_PRIOR, VK_RETURN, VK_UP, WM_APP, WM_CAPTURECHANGED,
    WM_CLOSE, WM_ERASEBKGND, WM_KEYDOWN, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP,
    WM_MOUSELEAVE, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_NCDESTROY, WM_PAINT, WM_SETCURSOR,
    WM_SETTINGCHANGE, WM_TIMER, WNDCLASSEXW, WS_CAPTION, WS_CLIPCHILDREN, WS_EX_DLGMODALFRAME,
    WS_OVERLAPPED, WS_SYSMENU,
};

const VK_BACK: usize = 0x08;
const WM_APP_RBROWSE_UPDATE: u32 = WM_APP + 24;
const WM_APP_RBROWSE_TLS_PROMPT: u32 = WM_APP + 25;
const TIMER_RBROWSE_SPINNER: usize = 41;
const CS_DBLCLKS: u32 = 0x0008;

// ─── 1. Smart Automatic Profile Display Name Generator ───────────────────────

fn extract_url_host_label(raw_url: &str) -> Option<String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority)
        .trim();
    if host_port.is_empty() {
        return None;
    }
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']')
            .next()
            .map(|h| format!("[{h}]"))
            .unwrap_or_else(|| host_port.to_string())
    } else {
        host_port
            .split(':')
            .next()
            .unwrap_or(host_port)
            .trim()
            .to_string()
    };
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn last_path_segment(raw_path: &str) -> Option<&str> {
    raw_path
        .trim()
        .trim_matches(|c| c == '/' || c == '\\')
        .rsplit(['/', '\\'])
        .find(|s| !s.trim().is_empty())
}

/// Generates a clean, user-friendly drive display name when the user leaves the Name field blank.
pub fn suggest_profile_display_name(p: &DriveProfile) -> String {
    match p.backend_kind {
        ProfileBackendKind::Sftp => {
            let host = p.sftp_host.trim();
            if !host.is_empty() {
                return format!("{host} (SFTP)");
            }
        }
        ProfileBackendKind::Ftp => {
            let host = p.ftp_host.trim();
            if !host.is_empty() {
                let tag = if p.ftp_security == FtpSecurityKind::Plain {
                    "FTP"
                } else {
                    "FTPS"
                };
                return format!("{host} ({tag})");
            }
        }
        ProfileBackendKind::WebDav => {
            if let Some(host) = extract_url_host_label(&p.webdav_endpoint) {
                return format!("{host} (WebDAV)");
            }
        }
        ProfileBackendKind::Smb => {
            let host = p.smb_host.trim();
            let share = p
                .smb_share
                .trim()
                .trim_matches(|c| c == '/' || c == '\\');
            if !share.is_empty() && !host.is_empty() {
                return format!("{share} ({host})");
            } else if !share.is_empty() {
                return format!("{share} (SMB)");
            } else if !host.is_empty() {
                return format!("{host} (SMB)");
            }
        }
        ProfileBackendKind::Nfs => {
            let host = p.nfs_host.trim();
            let leaf = last_path_segment(&p.remote_root);
            if !host.is_empty() {
                if let Some(dir) = leaf {
                    return format!("{dir} ({host} NFS)");
                }
                return format!("{host} (NFS)");
            }
        }
        ProfileBackendKind::HttpDir => {
            if let Some(host) = extract_url_host_label(&p.http_endpoint) {
                return format!("{host} (HTTP)");
            }
        }
        ProfileBackendKind::S3 => {
            let bucket = p.s3_bucket.trim();
            if !bucket.is_empty() {
                return format!("{bucket} (S3)");
            }
        }
        ProfileBackendKind::OneDrive => return String::from("Microsoft OneDrive"),
        ProfileBackendKind::Dropbox => return String::from("Dropbox"),
        ProfileBackendKind::GoogleDrive => return String::from("Google Drive"),
        ProfileBackendKind::LocalFolder => {
            if let Some(leaf) = last_path_segment(&p.local_backing_path) {
                return format!("{leaf} ({})", t("backend.short.local_folder"));
            }
        }
    }
    String::from(t("common.default_drive_name"))
}

// ─── 2. Smart URI / UNC / SCP Address Auto-Parser ────────────────────────────

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedAddressFields {
    pub switch_backend: Option<ProfileBackendKind>,
    pub switch_ftp_security: Option<FtpSecurityKind>,
    pub host_or_url: String,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub share: Option<String>,
    pub domain: Option<String>,
    pub remote_path: Option<String>,
}

fn split_host_and_optional_port(raw_hp: &str) -> (String, Option<u16>) {
    let hp = raw_hp.trim();
    if let Some(rest) = hp.strip_prefix('[') {
        if let Some((v6, after)) = rest.split_once(']') {
            let port = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p > 0);
            return (format!("[{v6}]"), port);
        }
    }
    // Plain IPv6 literal without brackets (2+ colons) -> no port suffix
    if hp.bytes().filter(|&b| b == b':').count() >= 2 {
        return (hp.to_string(), None);
    }
    if let Some((h, p_str)) = hp.rsplit_once(':') {
        if !h.is_empty() {
            if let Ok(port) = p_str.parse::<u16>() {
                if port > 0 {
                    return (h.trim().to_string(), Some(port));
                }
            }
        }
    }
    (hp.to_string(), None)
}

fn normalize_slash_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return None;
    }
    let clean = trimmed.replace('\\', "/");
    let parts: Vec<&str> = clean
        .split('/')
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if parts.is_empty() {
        None
    } else {
        Some(format!("/{}", parts.join("/")))
    }
}

fn split_authority_and_path(rest: &str) -> (&str, &str) {
    match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    }
}

fn split_userinfo_and_hostport(authority: &str) -> (Option<&str>, &str) {
    match authority.rsplit_once('@') {
        Some((ui, hp)) if !hp.is_empty() => (Some(ui), hp),
        _ => (None, authority),
    }
}

fn split_user_and_pass(userinfo: &str) -> (Option<String>, Option<String>) {
    match userinfo.split_once(':') {
        Some((u, p)) => (
            (!u.trim().is_empty()).then(|| u.trim().to_string()),
            (!p.is_empty()).then(|| p.to_string()),
        ),
        None => ((!userinfo.trim().is_empty()).then(|| userinfo.trim().to_string()), None),
    }
}

/// Parses pasted URIs (`sftp://user@host:2222/path`, `ftpes://...`, `smb://...`, `nfs://...`,
/// `davs://...`), Windows UNC paths (`\\192.168.1.10\Media\Docs`), and SCP/NFS shorthand
/// (`user@192.168.1.10:/volume1/media`, `192.168.1.10:2222/path`) into structured form fields.
///
/// Returns `None` when `raw_input` is already a clean hostname or plain endpoint URL.
pub fn parse_smart_address_for_backend(
    current_kind: ProfileBackendKind,
    raw_input: &str,
) -> Option<ParsedAddressFields> {
    let trimmed = raw_input.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. Windows UNC share path: `\\192.168.1.10\Media\Sub` (or `//192.168.1.10/Media` without `://`)
    if let Some(unc_body) = trimmed
        .strip_prefix(r"\\")
        .or_else(|| (!trimmed.contains("://")).then(|| trimmed.strip_prefix("//")).flatten())
    {
        let norm = unc_body.replace('\\', "/");
        let mut segs = norm.split('/').filter(|s| !s.trim().is_empty());
        let host_raw = segs.next()?;
        let (host, port) = split_host_and_optional_port(host_raw);
        if host.is_empty() {
            return None;
        }
        let share = segs.next().map(|s| s.trim().to_string());
        let rest_segs: Vec<&str> = segs.collect();
        let remote_path = if rest_segs.is_empty() {
            None
        } else {
            Some(format!("/{}", rest_segs.join("/")))
        };
        return Some(ParsedAddressFields {
            switch_backend: if current_kind != ProfileBackendKind::Smb {
                Some(ProfileBackendKind::Smb)
            } else {
                None
            },
            host_or_url: host,
            port,
            share,
            remote_path,
            ..ParsedAddressFields::default()
        });
    }

    // 2. Explicit URI with `scheme://...`
    if let Some((scheme_raw, after_scheme)) = trimmed.split_once("://") {
        let scheme = scheme_raw.trim().to_ascii_lowercase();
        let (authority, path_part) = split_authority_and_path(after_scheme.trim());

        match scheme.as_str() {
            "sftp" | "ssh" => {
                let (ui_opt, hp) = split_userinfo_and_hostport(authority);
                let (host, port) = split_host_and_optional_port(hp);
                if host.is_empty() {
                    return None;
                }
                let (username, password) = ui_opt.map(split_user_and_pass).unwrap_or((None, None));
                return Some(ParsedAddressFields {
                    switch_backend: (current_kind != ProfileBackendKind::Sftp)
                        .then_some(ProfileBackendKind::Sftp),
                    host_or_url: host,
                    port,
                    username,
                    password,
                    remote_path: normalize_slash_path(path_part),
                    ..ParsedAddressFields::default()
                });
            }
            "ftp" | "ftpes" | "ftps" => {
                let (ui_opt, hp) = split_userinfo_and_hostport(authority);
                let (host, port) = split_host_and_optional_port(hp);
                if host.is_empty() {
                    return None;
                }
                let sec = match scheme.as_str() {
                    "ftp" => FtpSecurityKind::Plain,
                    "ftps" => FtpSecurityKind::ImplicitTls,
                    _ => FtpSecurityKind::ExplicitTls,
                };
                let effective_port = port.or(if sec == FtpSecurityKind::ImplicitTls {
                    Some(990)
                } else {
                    None
                });
                let (username, password) = ui_opt.map(split_user_and_pass).unwrap_or((None, None));
                return Some(ParsedAddressFields {
                    switch_backend: (current_kind != ProfileBackendKind::Ftp)
                        .then_some(ProfileBackendKind::Ftp),
                    switch_ftp_security: Some(sec),
                    host_or_url: host,
                    port: effective_port,
                    username,
                    password,
                    remote_path: normalize_slash_path(path_part),
                    ..ParsedAddressFields::default()
                });
            }
            "smb" | "cifs" => {
                let (ui_opt, hp) = split_userinfo_and_hostport(authority);
                let (host, port) = split_host_and_optional_port(hp);
                if host.is_empty() {
                    return None;
                }
                let (domain, username, password) = if let Some(ui) = ui_opt {
                    let (dom_opt, rest_ui) = match ui.split_once(';') {
                        Some((d, r)) => (
                            (!d.trim().is_empty()).then(|| d.trim().to_string()),
                            r,
                        ),
                        None => (None, ui),
                    };
                    let (u, p) = split_user_and_pass(rest_ui);
                    (dom_opt, u, p)
                } else {
                    (None, None, None)
                };
                let mut segs = path_part.split('/').filter(|s| !s.trim().is_empty());
                let share = segs.next().map(|s| s.trim().to_string());
                let sub: Vec<&str> = segs.collect();
                let remote_path = (!sub.is_empty()).then(|| format!("/{}", sub.join("/")));
                return Some(ParsedAddressFields {
                    switch_backend: (current_kind != ProfileBackendKind::Smb)
                        .then_some(ProfileBackendKind::Smb),
                    host_or_url: host,
                    port,
                    username,
                    password,
                    share,
                    domain,
                    remote_path,
                    ..ParsedAddressFields::default()
                });
            }
            "nfs" => {
                let (_, hp) = split_userinfo_and_hostport(authority);
                let (host, port) = split_host_and_optional_port(hp);
                if host.is_empty() {
                    return None;
                }
                return Some(ParsedAddressFields {
                    switch_backend: (current_kind != ProfileBackendKind::Nfs)
                        .then_some(ProfileBackendKind::Nfs),
                    host_or_url: host,
                    port,
                    remote_path: normalize_slash_path(path_part),
                    ..ParsedAddressFields::default()
                });
            }
            "dav" | "davs" | "webdav" | "webdavs" => {
                let http_scheme = if scheme.ends_with('s') {
                    "https"
                } else {
                    "http"
                };
                let (ui_opt, hp) = split_userinfo_and_hostport(authority);
                if hp.is_empty() {
                    return None;
                }
                let (username, password) = ui_opt.map(split_user_and_pass).unwrap_or((None, None));
                return Some(ParsedAddressFields {
                    switch_backend: (current_kind != ProfileBackendKind::WebDav)
                        .then_some(ProfileBackendKind::WebDav),
                    host_or_url: format!("{http_scheme}://{hp}{path_part}"),
                    username,
                    password,
                    ..ParsedAddressFields::default()
                });
            }
            "http" | "https" => {
                // For URL-based backends (WebDAV, HttpDir, S3), keep full http(s) URL intact,
                // only stripping embedded `user:pass@` credentials if present!
                if matches!(
                    current_kind,
                    ProfileBackendKind::WebDav
                        | ProfileBackendKind::HttpDir
                        | ProfileBackendKind::S3
                ) {
                    let (ui_opt, hp) = split_userinfo_and_hostport(authority);
                    let ui = ui_opt?;
                    let (username, password) = split_user_and_pass(ui);
                    return Some(ParsedAddressFields {
                        host_or_url: format!("{scheme}://{hp}{path_part}"),
                        username,
                        password,
                        ..ParsedAddressFields::default()
                    });
                }
                return None;
            }
            _ => return None,
        }
    }

    // 3. Host-only backends (SFTP, FTP, SMB, NFS): handle `user@host`, `host:/export`, `host:2222/path`
    if !matches!(
        current_kind,
        ProfileBackendKind::Sftp
            | ProfileBackendKind::Ftp
            | ProfileBackendKind::Smb
            | ProfileBackendKind::Nfs
    ) {
        return None;
    }

    let (ui_opt, rest) = match trimmed.split_once('@') {
        Some((ui, after)) if !ui.contains('/') && !after.is_empty() => (Some(ui), after),
        _ => (None, trimmed),
    };

    // Check SCP / Linux NFS `host:/remote/path` syntax (e.g. `192.168.1.10:/volume1/media`)
    if !rest.starts_with('[') {
        if let Some((h_part, p_part)) = rest.split_once(":/") {
            if !h_part.is_empty() && !h_part.contains(':') {
                let (username, password) = ui_opt.map(split_user_and_pass).unwrap_or((None, None));
                return Some(ParsedAddressFields {
                    host_or_url: h_part.trim().to_string(),
                    username,
                    password,
                    remote_path: normalize_slash_path(&format!("/{p_part}")),
                    ..ParsedAddressFields::default()
                });
            }
        }
    }

    // Check `host[:port][/path]` or `user@host[:port]`
    let (hp_part, slash_path) = split_authority_and_path(rest);
    let (host, port) = split_host_and_optional_port(hp_part);
    if host.is_empty() {
        return None;
    }
    let remote_path = normalize_slash_path(slash_path);
    let (username, password) = ui_opt.map(split_user_and_pass).unwrap_or((None, None));

    if username.is_some() || password.is_some() || port.is_some() || remote_path.is_some() {
        Some(ParsedAddressFields {
            host_or_url: host,
            port,
            username,
            password,
            remote_path,
            ..ParsedAddressFields::default()
        })
    } else {
        None
    }
}

// ─── 3. Asynchronous Fluent `Select Remote Folder` Modal Dialog ──────────────

const RBROWSE_CLASS_NAME: &str = "VeloMountRemoteBrowseModal";
static RBROWSE_CLASS_REG: AtomicBool = AtomicBool::new(false);

const MODAL_W: i32 = 540;
const MODAL_H: i32 = 432;
const ROW_H_LOGICAL: i32 = 34;

enum WorkerCmd {
    Navigate { req_id: u64, rel_path: String },
    Quit,
}

struct WorkerResult {
    req_id: u64,
    rel_path: String,
    full_display_path: String,
    outcome: Result<Vec<String>, String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrowseHot {
    BtnUp,
    BtnRefresh,
    FolderRow(usize),
    ScrollThumb,
    ScrollTrack,
    BtnSelect,
    BtnCancel,
}

struct RemoteBrowseState {
    dpi: u32,
    palette: FluentPalette,
    fonts: FluentFonts,
    cmd_tx: Sender<WorkerCmd>,
    latest_res: Arc<Mutex<Option<WorkerResult>>>,
    #[allow(clippy::type_complexity)]
    tls_prompt_slot: Arc<Mutex<Option<(velomount_core::TlsCertRejection, Sender<Result<bool, String>>)>>>,
    req_seq: AtomicU64,
    active_req_id: u64,

    connected_once: bool,
    loading: bool,
    spinner_deg: f32,
    current_rel: String,
    current_full_path: String,
    folders: Vec<String>,
    error_msg: Option<String>,

    selected_idx: Option<usize>,
    scroll_y: i32,
    dragging_scroll: Option<i32>,
    hovered: Option<BrowseHot>,
    pressed: Option<BrowseHot>,
    tracking_mouse: bool,
    chosen_path: Option<String>,
}

impl RemoteBrowseState {
    fn rc_btn_up(&self) -> RECT {
        rect_dpi(18, 14, 78, 30, self.dpi)
    }

    fn rc_path_box(&self) -> RECT {
        rect_dpi(102, 14, 330, 30, self.dpi)
    }

    fn rc_btn_refresh(&self) -> RECT {
        rect_dpi(438, 14, 84, 30, self.dpi)
    }

    fn rc_list_card(&self) -> RECT {
        rect_dpi(18, 52, 504, 314, self.dpi)
    }

    fn rc_list_viewport(&self) -> RECT {
        let pad = scale_dpi(4, self.dpi);
        let card = self.rc_list_card();
        let sb_reserve = if self.max_scroll_px() > 0 {
            scale_dpi(12, self.dpi)
        } else {
            0
        };
        RECT {
            left: card.left + pad,
            top: card.top + pad,
            right: (card.right - pad - sb_reserve).max(card.left + pad + 20),
            bottom: (card.bottom - pad).max(card.top + pad + 20),
        }
    }

    fn rc_scroll_track(&self) -> RECT {
        let card = self.rc_list_card();
        let pad = scale_dpi(5, self.dpi);
        RECT {
            left: card.right - pad - scale_dpi(8, self.dpi),
            top: card.top + pad,
            right: card.right - pad,
            bottom: card.bottom - pad,
        }
    }

    fn rc_btn_select(&self) -> RECT {
        rect_dpi(282, 382, 134, 34, self.dpi)
    }

    fn rc_btn_cancel(&self) -> RECT {
        rect_dpi(424, 382, 98, 34, self.dpi)
    }

    fn row_height_px(&self) -> i32 {
        scale_dpi(ROW_H_LOGICAL, self.dpi).max(24)
    }

    fn content_height_px(&self) -> i32 {
        (self.folders.len() as i32) * self.row_height_px()
    }

    fn view_height_px(&self) -> i32 {
        let card = self.rc_list_card();
        (card.bottom - card.top - scale_dpi(8, self.dpi)).max(1)
    }

    fn max_scroll_px(&self) -> i32 {
        (self.content_height_px() - self.view_height_px()).max(0)
    }

    fn can_go_up(&self) -> bool {
        !self.loading && self.connected_once && self.current_rel != "/"
    }

    fn target_return_path(&self) -> String {
        if let Some(idx) = self.selected_idx {
            if let Some(sub) = self.folders.get(idx) {
                return join_display_child(&self.current_full_path, sub);
            }
        }
        self.current_full_path.clone()
    }

    fn ensure_selected_visible(&mut self) {
        let Some(idx) = self.selected_idx else {
            return;
        };
        let rh = self.row_height_px();
        let top = (idx as i32) * rh;
        let bot = top + rh;
        let vh = self.view_height_px();
        let max_s = self.max_scroll_px();
        if top < self.scroll_y {
            self.scroll_y = top.clamp(0, max_s);
        } else if bot > self.scroll_y + vh {
            self.scroll_y = (bot - vh).clamp(0, max_s);
        }
    }

    fn request_navigate(&mut self, hwnd: isize, next_rel: String) {
        let next_id = self.req_seq.fetch_add(1, Ordering::Relaxed) + 1;
        self.active_req_id = next_id;
        self.loading = true;
        self.error_msg = None;
        let _ = self.cmd_tx.send(WorkerCmd::Navigate {
            req_id: next_id,
            rel_path: next_rel,
        });
        unsafe {
            SetTimer(hwnd, TIMER_RBROWSE_SPINNER, 70, core::ptr::null());
            InvalidateRect(hwnd, core::ptr::null(), 0);
        }
    }

    fn navigate_up(&mut self, hwnd: isize) {
        if !self.can_go_up() {
            return;
        }
        let parent = parent_unix_path(&self.current_rel);
        self.request_navigate(hwnd, parent);
    }

    fn enter_folder_at(&mut self, hwnd: isize, idx: usize) {
        if self.loading {
            return;
        }
        if let Some(name) = self.folders.get(idx).cloned() {
            let child = join_display_child(&self.current_rel, &name);
            self.request_navigate(hwnd, child);
        }
    }

    fn hit_test(&self, x: i32, y: i32) -> Option<BrowseHot> {
        if self.can_go_up() && pt_in_rect(self.rc_btn_up(), x, y) {
            return Some(BrowseHot::BtnUp);
        }
        if !self.loading && self.connected_once && pt_in_rect(self.rc_btn_refresh(), x, y) {
            return Some(BrowseHot::BtnRefresh);
        }
        if !self.loading && self.connected_once && pt_in_rect(self.rc_btn_select(), x, y) {
            return Some(BrowseHot::BtnSelect);
        }
        if pt_in_rect(self.rc_btn_cancel(), x, y) {
            return Some(BrowseHot::BtnCancel);
        }
        if !self.loading && self.max_scroll_px() > 0 {
            let track = self.rc_scroll_track();
            if let Some(thumb) = compute_scrollbar_thumb_rect(
                track,
                self.content_height_px(),
                self.view_height_px(),
                self.scroll_y,
                scale_dpi(26, self.dpi),
            ) {
                if pt_in_rect(thumb, x, y) {
                    return Some(BrowseHot::ScrollThumb);
                }
                if pt_in_rect(track, x, y) {
                    return Some(BrowseHot::ScrollTrack);
                }
            }
        }
        let vp = self.rc_list_viewport();
        if !self.loading && pt_in_rect(vp, x, y) {
            let rel_y = y - vp.top + self.scroll_y;
            if rel_y >= 0 {
                let idx = (rel_y / self.row_height_px()) as usize;
                if idx < self.folders.len() {
                    return Some(BrowseHot::FolderRow(idx));
                }
            }
        }
        None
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

    fn paint_to_canvas(&self, cv: &FluentCanvas) {
        let p = &self.palette;
        let d = self.dpi;
        cv.fill_rect(rect(0, 0, cv.width, cv.height), p.bg_window);
        cv.draw_hline(0, cv.width, 0, p.border_divider);

        // 1. Top Navigation Bar: [<- Up] [ /current/path ] [Refresh]
        cv.draw_icon_text_button(
            self.rc_btn_up(),
            ICON_BACK,
            t("rbrowse.btn_up"),
            ButtonStyle::Secondary,
            self.hovered == Some(BrowseHot::BtnUp),
            self.pressed == Some(BrowseHot::BtnUp),
            self.can_go_up(),
            &self.fonts,
            false,
            p,
            d,
        );

        let pbox = self.rc_path_box();
        cv.draw_card(pbox, scale_dpi(4, d) as f32, p.bg_input, p.border_input);
        cv.draw_text(
            rect(
                pbox.left + scale_dpi(10, d),
                pbox.top,
                (pbox.right - pbox.left - scale_dpi(20, d)).max(16),
                pbox.bottom - pbox.top,
            ),
            &self.current_full_path,
            self.fonts.body_bold,
            p.text_primary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        cv.draw_icon_text_button(
            self.rc_btn_refresh(),
            ICON_SYNC,
            t("rbrowse.btn_refresh"),
            ButtonStyle::Secondary,
            self.hovered == Some(BrowseHot::BtnRefresh),
            self.pressed == Some(BrowseHot::BtnRefresh),
            !self.loading && self.connected_once,
            &self.fonts,
            false,
            p,
            d,
        );

        // 2. Main Folder List Card
        let list_card = self.rc_list_card();
        cv.draw_card(list_card, scale_dpi(8, d) as f32, p.bg_card, p.border_card);

        if self.loading {
            let cx = ((list_card.left + list_card.right) / 2) as f32;
            let cy = (list_card.top + scale_dpi(126, d)) as f32;
            let r = scale_dpi(14, d) as f32;
            let track = if p.is_dark {
                Color::rgba(255, 255, 255, 26)
            } else {
                Color::rgba(0, 0, 0, 22)
            };
            cv.draw_spinner_arc(
                cx,
                cy,
                r,
                self.spinner_deg,
                track,
                p.accent_indicator,
                scale_dpi(2, d).max(2) as f32 * 1.15,
            );
            let status_txt = if !self.connected_once {
                String::from(t("rbrowse.connecting"))
            } else {
                tf(
                    "rbrowse.loading",
                    &[("path", self.current_full_path.as_str())],
                )
            };
            cv.draw_text(
                rect(
                    list_card.left + scale_dpi(24, d),
                    list_card.top + scale_dpi(156, d),
                    list_card.right - list_card.left - scale_dpi(48, d),
                    scale_dpi(28, d),
                ),
                &status_txt,
                self.fonts.body,
                p.text_secondary,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
            );
        } else if let Some(ref err) = self.error_msg {
            cv.draw_text(
                rect(
                    list_card.left + scale_dpi(28, d),
                    list_card.top + scale_dpi(96, d),
                    list_card.right - list_card.left - scale_dpi(56, d),
                    scale_dpi(120, d),
                ),
                err,
                self.fonts.body,
                p.danger_text,
                DT_CENTER | DT_WORDBREAK,
            );
        } else if self.folders.is_empty() {
            cv.draw_text(
                rect(
                    list_card.left + scale_dpi(24, d),
                    list_card.top + scale_dpi(136, d),
                    list_card.right - list_card.left - scale_dpi(48, d),
                    scale_dpi(32, d),
                ),
                t("rbrowse.empty"),
                self.fonts.body,
                p.text_secondary,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
        } else {
            let vp = self.rc_list_viewport();
            let saved = cv.set_clip_rect(vp);
            let rh = self.row_height_px();

            for (idx, folder_name) in self.folders.iter().enumerate() {
                let ry = vp.top + (idx as i32) * rh - self.scroll_y;
                if ry + rh < vp.top || ry > vp.bottom {
                    continue;
                }
                let row_rc = rect(vp.left, ry, vp.right - vp.left, rh);
                let is_sel = self.selected_idx == Some(idx);
                let is_hot = self.hovered == Some(BrowseHot::FolderRow(idx));

                if is_sel || is_hot {
                    let bg = if is_sel {
                        p.bg_nav_selected
                    } else {
                        p.bg_nav_hover
                    };
                    cv.fill_round_rect_f(
                        (row_rc.left + scale_dpi(2, d)) as f32,
                        (ry + scale_dpi(1, d)) as f32,
                        (row_rc.right - row_rc.left - scale_dpi(4, d)) as f32,
                        (rh - scale_dpi(2, d)) as f32,
                        scale_dpi(4, d) as f32,
                        bg,
                    );
                }
                if is_sel {
                    let bw = scale_dpi(3, d).max(2) as f32;
                    let bh = scale_dpi(16, d) as f32;
                    cv.fill_round_rect_f(
                        (row_rc.left + scale_dpi(4, d)) as f32,
                        ry as f32 + (rh as f32 - bh) * 0.5,
                        bw,
                        bh,
                        bw * 0.5,
                        p.accent_indicator,
                    );
                }

                let folder_col = if p.is_dark {
                    Color::rgb(252, 211, 77)
                } else {
                    Color::rgb(217, 119, 6)
                };
                if self.fonts.icon_md != 0 {
                    cv.draw_text(
                        rect(row_rc.left + scale_dpi(12, d), ry, scale_dpi(22, d), rh),
                        ICON_FOLDER_OPEN,
                        self.fonts.icon_md,
                        folder_col,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                }
                cv.draw_text(
                    rect(
                        row_rc.left + scale_dpi(40, d),
                        ry,
                        (row_rc.right - row_rc.left - scale_dpi(64, d)).max(20),
                        rh,
                    ),
                    folder_name,
                    if is_sel {
                        self.fonts.body_bold
                    } else {
                        self.fonts.body
                    },
                    p.text_primary,
                    DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
                );
                cv.draw_chevron(
                    (row_rc.right - scale_dpi(14, d)) as f32,
                    ry as f32 + (rh as f32) * 0.5,
                    scale_dpi(3, d).max(3) as f32,
                    false,
                    p.text_muted,
                    scale_dpi(1, d).max(1) as f32 * 1.25,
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
                        || matches!(
                            self.hovered,
                            Some(BrowseHot::ScrollThumb | BrowseHot::ScrollTrack)
                        );
                    cv.draw_scrollbar(track, thumb, sb_hot, p, d);
                }
            }
        }

        // 3. Footer Selection Preview & Action Buttons
        let sel_preview = if self.connected_once {
            let target = self.target_return_path();
            tf("rbrowse.selected_target", &[("path", target.as_str())])
        } else {
            String::from(t("rbrowse.hint_doubleclick"))
        };
        cv.draw_text(
            rect_dpi(20, 382, 254, 34, d),
            &sel_preview,
            self.fonts.caption,
            p.text_secondary,
            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        );

        cv.draw_button(
            self.rc_btn_select(),
            t("rbrowse.btn_select"),
            ButtonStyle::Accent,
            self.hovered == Some(BrowseHot::BtnSelect),
            self.pressed == Some(BrowseHot::BtnSelect),
            !self.loading && self.connected_once && self.error_msg.is_none(),
            self.fonts.body_bold,
            p,
            d,
        );
        cv.draw_button(
            self.rc_btn_cancel(),
            t("common.cancel"),
            ButtonStyle::Secondary,
            self.hovered == Some(BrowseHot::BtnCancel),
            self.pressed == Some(BrowseHot::BtnCancel),
            true,
            self.fonts.body,
            p,
            d,
        );
    }
}

fn join_display_child(base: &str, child: &str) -> String {
    let b = base.trim();
    let c = child.trim().trim_matches('/');
    if c.is_empty() {
        if b.is_empty() {
            String::from("/")
        } else {
            b.to_string()
        }
    } else if b.is_empty() || b == "/" {
        format!("/{c}")
    } else {
        format!("{}/{c}", b.trim_end_matches('/'))
    }
}

fn parent_unix_path(path: &str) -> String {
    let trimmed = path.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return String::from("/");
    }
    match trimmed.rfind('/') {
        Some(0) | None => String::from("/"),
        Some(idx) => trimmed[..idx].to_string(),
    }
}

/// Opens an asynchronous Windows 11 Fluent modal dialog allowing the user to browse remote
/// directories on `draft_profile` and returns the chosen path (or `None` if cancelled).
pub fn prompt_remote_folder_modal(
    owner_hwnd: isize,
    app_icon: isize,
    draft_profile: DriveProfile,
) -> Option<String> {
    let h_inst = unsafe { GetModuleHandleW(core::ptr::null()) };
    let cls_w = to_wide(RBROWSE_CLASS_NAME);
    if !RBROWSE_CLASS_REG.swap(true, Ordering::SeqCst) {
        let wc = WNDCLASSEXW {
            cb_size: size_of::<WNDCLASSEXW>() as u32,
            style: CS_DBLCLKS,
            lpfn_wnd_proc: Some(remote_browse_wnd_proc),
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

    let win_style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_CLIPCHILDREN;
    let ex_style = WS_EX_DLGMODALFRAME;
    let mut frame = rect(0, 0, scale_dpi(MODAL_W, dpi), scale_dpi(MODAL_H, dpi));
    unsafe {
        AdjustWindowRectEx(&mut frame, win_style, 0, ex_style);
    }
    let w = frame.right - frame.left;
    let h = frame.bottom - frame.top;
    let x = ((unsafe { GetSystemMetrics(0) } - w) / 2).max(40);
    let y = ((unsafe { GetSystemMetrics(1) } - h) / 2).max(40);

    let (proto_tag, _, _, _) = backend_visual_spec(draft_profile.backend_kind, true);
    let title_w = to_wide(&tf("rbrowse.title", &[("proto", proto_tag)]));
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

    let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCmd>();
    let latest_res: Arc<Mutex<Option<WorkerResult>>> = Arc::new(Mutex::new(None));
    let res_slot = latest_res.clone();
    #[allow(clippy::type_complexity)]
    let tls_prompt_slot: Arc<Mutex<Option<(velomount_core::TlsCertRejection, Sender<Result<bool, String>>)>>> =
        Arc::new(Mutex::new(None));
    let tls_prompt_worker = tls_prompt_slot.clone();

    let init_display = if draft_profile.remote_root.trim().is_empty() {
        String::from("/")
    } else {
        draft_profile.remote_root.trim().to_string()
    };

    let mut modal_state = Box::new(RemoteBrowseState {
        dpi,
        palette,
        fonts,
        cmd_tx: cmd_tx.clone(),
        latest_res,
        tls_prompt_slot,
        req_seq: AtomicU64::new(1),
        active_req_id: 1,
        connected_once: false,
        loading: true,
        spinner_deg: 0.0,
        current_rel: String::from("/"),
        current_full_path: init_display,
        folders: Vec::new(),
        error_msg: None,
        selected_idx: None,
        scroll_y: 0,
        dragging_scroll: None,
        hovered: None,
        pressed: None,
        tracking_mouse: false,
        chosen_path: None,
    });
    let state_ptr: *mut RemoteBrowseState = &mut *modal_state;

    // Spawn persistent single-connection directory browser worker
    std::thread::Builder::new()
        .name(String::from("velomount-remote-browser"))
        .spawn(move || {
            let post_res = |res: WorkerResult| {
                *res_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(res);
                if unsafe { IsWindow(dlg) } != 0 {
                    unsafe {
                        let _ = PostMessageW(dlg, WM_APP_RBROWSE_UPDATE, 0, 0);
                    }
                }
            };

            let session: RemoteDirSession = loop {
                match connect_remote_dir_session_detailed(&draft_profile) {
                    Ok(s) => break s,
                    Err(fail) => {
                        if let Some(rej) = fail.tls_rejection.filter(is_promptable_tls_rejection) {
                            let (reply_tx, reply_rx) = mpsc::channel::<Result<bool, String>>();
                            *tls_prompt_worker
                                .lock()
                                .unwrap_or_else(|e| e.into_inner()) = Some((rej, reply_tx));
                            if unsafe { IsWindow(dlg) } == 0 {
                                return;
                            }
                            unsafe {
                                let _ = PostMessageW(dlg, WM_APP_RBROWSE_TLS_PROMPT, 0, 0);
                            }
                            match reply_rx.recv() {
                                Ok(Ok(true)) => continue,
                                Ok(Ok(false)) => {
                                    post_res(WorkerResult {
                                        req_id: 1,
                                        rel_path: String::from("/"),
                                        full_display_path: String::from("/"),
                                        outcome: Err(String::from(t("tls.err.user_declined"))),
                                    });
                                    return;
                                }
                                Ok(Err(e)) => {
                                    post_res(WorkerResult {
                                        req_id: 1,
                                        rel_path: String::from("/"),
                                        full_display_path: String::from("/"),
                                        outcome: Err(e),
                                    });
                                    return;
                                }
                                Err(_) => return,
                            }
                        }
                        post_res(WorkerResult {
                            req_id: 1,
                            rel_path: String::from("/"),
                            full_display_path: String::from("/"),
                            outcome: Err(fail.message),
                        });
                        return;
                    }
                }
            };

            // Initial directory listing (gracefully falling back to "/" if typed path doesn't exist yet!)
            let init_rel = session.initial_rel_path().to_string();
            let (actual_rel, first_out) = match session.list_subdirs(&init_rel) {
                Ok(list) => (init_rel, Ok(list)),
                Err(_) if init_rel != "/" => match session.list_subdirs("/") {
                    Ok(root_list) => (String::from("/"), Ok(root_list)),
                    Err(e) => (String::from("/"), Err(e)),
                },
                Err(e) => (init_rel, Err(e)),
            };
            post_res(WorkerResult {
                req_id: 1,
                full_display_path: session.display_full_path(&actual_rel),
                rel_path: actual_rel,
                outcome: first_out,
            });

            while let Ok(cmd) = cmd_rx.recv() {
                match cmd {
                    WorkerCmd::Quit => break,
                    WorkerCmd::Navigate { req_id, rel_path } => {
                        let outcome = session.list_subdirs(&rel_path);
                        post_res(WorkerResult {
                            req_id,
                            full_display_path: session.display_full_path(&rel_path),
                            rel_path,
                            outcome,
                        });
                    }
                }
            }
        })
        .ok();

    unsafe {
        SetWindowLongPtrW(dlg, GWLP_USERDATA, state_ptr as isize);
        if owner_hwnd != 0 {
            EnableWindow(owner_hwnd, 0);
        }
        SetTimer(dlg, TIMER_RBROWSE_SPINNER, 70, core::ptr::null());
        ShowWindow(dlg, SW_SHOW);
        UpdateWindow(dlg);
        SetForegroundWindow(dlg);
        SetFocus(dlg);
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

    let _ = cmd_tx.send(WorkerCmd::Quit);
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
    modal_state.chosen_path
}

unsafe extern "system" fn remote_browse_wnd_proc(
    hwnd: isize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    catch_wndproc("remote_browse_wnd_proc", || {
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut RemoteBrowseState;
        if ptr.is_null() {
            return unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) };
        }
        let st = unsafe { &mut *ptr };

        match msg {
            WM_ERASEBKGND => 1,
            WM_PAINT => {
                st.paint(hwnd);
                0
            }
            WM_SETTINGCHANGE => {
                st.palette = FluentPalette::from_system();
                apply_win11_window_theme(hwnd, &st.palette);
                unsafe {
                    InvalidateRect(hwnd, core::ptr::null(), 0);
                }
                0
            }
            WM_TIMER => {
                if w_param == TIMER_RBROWSE_SPINNER {
                    if st.loading {
                        st.spinner_deg = (st.spinner_deg + 32.0) % 360.0;
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    } else {
                        unsafe {
                            KillTimer(hwnd, TIMER_RBROWSE_SPINNER);
                        }
                    }
                }
                0
            }
            WM_APP_RBROWSE_TLS_PROMPT => {
                let req_opt = st
                    .tls_prompt_slot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take();
                if let Some((rej, reply_tx)) = req_opt {
                    let res = prompt_tls_certificate_trust(hwnd, &rej);
                    let _ = reply_tx.send(res);
                }
                0
            }
            WM_APP_RBROWSE_UPDATE => {
                let res_opt = st
                    .latest_res
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take();
                if let Some(res) = res_opt {
                    if res.req_id == st.active_req_id {
                        st.loading = false;
                        unsafe {
                            KillTimer(hwnd, TIMER_RBROWSE_SPINNER);
                        }
                        match res.outcome {
                            Ok(list) => {
                                st.connected_once = true;
                                st.current_rel = res.rel_path;
                                st.current_full_path = res.full_display_path;
                                st.folders = list;
                                st.error_msg = None;
                                st.selected_idx = None;
                                st.scroll_y = 0;
                            }
                            Err(err) => {
                                st.error_msg = Some(err);
                            }
                        }
                        unsafe {
                            InvalidateRect(hwnd, core::ptr::null(), 0);
                        }
                    }
                }
                0
            }
            WM_SETCURSOR => {
                if (l_param & 0xFFFF) == 1 {
                    if let Some(hot) = st.hovered {
                        let cur = match hot {
                            BrowseHot::ScrollThumb | BrowseHot::ScrollTrack => IDC_ARROW,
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

                if let Some(grab_off) = st.dragging_scroll {
                    let track = st.rc_scroll_track();
                    if let Some(thumb) = compute_scrollbar_thumb_rect(
                        track,
                        st.content_height_px(),
                        st.view_height_px(),
                        st.scroll_y,
                        scale_dpi(26, st.dpi),
                    ) {
                        let avail = ((track.bottom - track.top) - (thumb.bottom - thumb.top)).max(1);
                        let rel = (y - grab_off - track.top).clamp(0, avail);
                        let next =
                            ((rel as i64 * st.max_scroll_px() as i64) / (avail as i64)) as i32;
                        if next != st.scroll_y {
                            st.scroll_y = next.clamp(0, st.max_scroll_px());
                            unsafe {
                                InvalidateRect(hwnd, core::ptr::null(), 0);
                            }
                        }
                    }
                    return 0;
                }

                let next = st.hit_test(x, y);
                if next != st.hovered {
                    st.hovered = next;
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                }
                0
            }
            WM_MOUSELEAVE => {
                st.tracking_mouse = false;
                if st.hovered.take().is_some() {
                    unsafe {
                        InvalidateRect(hwnd, core::ptr::null(), 0);
                    }
                }
                0
            }
            WM_MOUSEWHEEL => {
                let max_s = st.max_scroll_px();
                if !st.loading && max_s > 0 {
                    let delta = ((w_param >> 16) & 0xFFFF) as i16 as i32;
                    let step = st.row_height_px() * 2;
                    let next = (st.scroll_y - (delta / 120) * step).clamp(0, max_s);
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
                let hit = st.hit_test(x, y);
                st.pressed = hit;
                match hit {
                    Some(BrowseHot::FolderRow(idx)) => {
                        st.selected_idx = Some(idx);
                    }
                    Some(BrowseHot::ScrollThumb) => {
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
                    Some(BrowseHot::ScrollTrack) => {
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
                    None if pt_in_rect(st.rc_list_viewport(), x, y) => {
                        st.selected_idx = None;
                    }
                    _ => {}
                }
                unsafe {
                    InvalidateRect(hwnd, core::ptr::null(), 0);
                }
                0
            }
            WM_LBUTTONDBLCLK => {
                let x = (l_param & 0xFFFF) as i16 as i32;
                let y = ((l_param >> 16) & 0xFFFF) as i16 as i32;
                if let Some(BrowseHot::FolderRow(idx)) = st.hit_test(x, y) {
                    st.enter_folder_at(hwnd, idx);
                }
                0
            }
            WM_LBUTTONUP => {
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
                if let Some(spot) = hit.filter(|_| hit == was) {
                    match spot {
                        BrowseHot::BtnUp => st.navigate_up(hwnd),
                        BrowseHot::BtnRefresh => {
                            let cur = st.current_rel.clone();
                            st.request_navigate(hwnd, cur);
                        }
                        BrowseHot::BtnSelect => {
                            st.chosen_path = Some(st.target_return_path());
                            unsafe {
                                DestroyWindow(hwnd);
                            }
                            return 0;
                        }
                        BrowseHot::BtnCancel => {
                            unsafe {
                                DestroyWindow(hwnd);
                            }
                            return 0;
                        }
                        BrowseHot::FolderRow(_)
                        | BrowseHot::ScrollThumb
                        | BrowseHot::ScrollTrack => {}
                    }
                }
                unsafe {
                    InvalidateRect(hwnd, core::ptr::null(), 0);
                }
                0
            }
            WM_KEYDOWN => {
                match w_param {
                    VK_ESCAPE => {
                        unsafe {
                            DestroyWindow(hwnd);
                        }
                        return 0;
                    }
                    VK_BACK => {
                        st.navigate_up(hwnd);
                        return 0;
                    }
                    VK_RETURN => {
                        if !st.loading && st.connected_once && st.error_msg.is_none() {
                            if let Some(idx) = st.selected_idx {
                                st.enter_folder_at(hwnd, idx);
                            } else {
                                st.chosen_path = Some(st.target_return_path());
                                unsafe {
                                    DestroyWindow(hwnd);
                                }
                            }
                        }
                        return 0;
                    }
                    VK_UP | VK_DOWN | VK_HOME | VK_END | VK_PRIOR | VK_NEXT => {
                        let count = st.folders.len();
                        if !st.loading && count > 0 {
                            let next = match (st.selected_idx, w_param) {
                                (_, VK_HOME) => 0,
                                (_, VK_END) => count - 1,
                                (None, VK_UP) => count - 1,
                                (None, _) => 0,
                                (Some(c), VK_UP) => c.saturating_sub(1),
                                (Some(c), VK_DOWN) => (c + 1).min(count - 1),
                                (Some(c), VK_PRIOR) => c.saturating_sub(6),
                                (Some(c), VK_NEXT) => (c + 6).min(count - 1),
                                (Some(c), _) => c,
                            };
                            st.selected_idx = Some(next);
                            st.ensure_selected_visible();
                            unsafe {
                                InvalidateRect(hwnd, core::ptr::null(), 0);
                            }
                        }
                        return 0;
                    }
                    _ => {}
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
                    KillTimer(hwnd, TIMER_RBROWSE_SPINNER);
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                }
                unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) }
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smart_address_parser_extracts_uris_unc_shares_and_scp_shorthand() {
        // 1. SFTP URI with user, custom port, and start path
        let sftp = parse_smart_address_for_backend(
            ProfileBackendKind::Sftp,
            "sftp://nana41na@192.168.219.102:2222/volume1/media",
        )
        .expect("sftp URI must parse");
        assert_eq!(sftp.switch_backend, None);
        assert_eq!(sftp.host_or_url, "192.168.219.102");
        assert_eq!(sftp.port, Some(2222));
        assert_eq!(sftp.username.as_deref(), Some("nana41na"));
        assert_eq!(sftp.remote_path.as_deref(), Some("/volume1/media"));

        // 2. SCP / Linux NFS shorthand `user@host:/export`
        let scp = parse_smart_address_for_backend(
            ProfileBackendKind::Sftp,
            "admin@nas.local:/volume1/homes",
        )
        .expect("SCP shorthand must parse");
        assert_eq!(scp.host_or_url, "nas.local");
        assert_eq!(scp.username.as_deref(), Some("admin"));
        assert_eq!(scp.remote_path.as_deref(), Some("/volume1/homes"));

        // 3. Windows UNC pasted while still on default SFTP switches to SMB automatically!
        let unc = parse_smart_address_for_backend(
            ProfileBackendKind::Sftp,
            r"\\192.168.1.10:4450\Media\Movies\4K",
        )
        .expect("UNC path must parse");
        assert_eq!(unc.switch_backend, Some(ProfileBackendKind::Smb));
        assert_eq!(unc.host_or_url, "192.168.1.10");
        assert_eq!(unc.port, Some(4450));
        assert_eq!(unc.share.as_deref(), Some("Media"));
        assert_eq!(unc.remote_path.as_deref(), Some("/Movies/4K"));

        // 4. FTPS URI switches FTP security mode & default port 990
        let ftps = parse_smart_address_for_backend(
            ProfileBackendKind::Ftp,
            "ftps://alice:pw123@ftp.example.com/pub/releases",
        )
        .expect("ftps URI must parse");
        assert_eq!(ftps.switch_ftp_security, Some(FtpSecurityKind::ImplicitTls));
        assert_eq!(ftps.host_or_url, "ftp.example.com");
        assert_eq!(ftps.port, Some(990));
        assert_eq!(ftps.username.as_deref(), Some("alice"));
        assert_eq!(ftps.password.as_deref(), Some("pw123"));
        assert_eq!(ftps.remote_path.as_deref(), Some("/pub/releases"));

        // 5. Plain hostname or normal WebDAV HTTPS URL returns None (left untouched)
        assert!(parse_smart_address_for_backend(ProfileBackendKind::Sftp, "192.168.219.102").is_none());
        assert!(parse_smart_address_for_backend(
            ProfileBackendKind::WebDav,
            "https://192.168.1.10:5006/dav"
        )
        .is_none());
    }

    #[test]
    fn automatic_display_name_generator_produces_clean_names_across_protocols() {
        let sftp = DriveProfile {
            backend_kind: ProfileBackendKind::Sftp,
            sftp_host: String::from("192.168.219.102"),
            ..DriveProfile::default()
        };
        assert_eq!(suggest_profile_display_name(&sftp), "192.168.219.102 (SFTP)");

        let smb = DriveProfile {
            backend_kind: ProfileBackendKind::Smb,
            smb_host: String::from("192.168.1.10"),
            smb_share: String::from("Media"),
            ..DriveProfile::default()
        };
        assert_eq!(suggest_profile_display_name(&smb), "Media (192.168.1.10)");

        let dav = DriveProfile {
            backend_kind: ProfileBackendKind::WebDav,
            webdav_endpoint: String::from("https://nas.example.com:5006/dav"),
            ..DriveProfile::default()
        };
        assert_eq!(suggest_profile_display_name(&dav), "nas.example.com (WebDAV)");
    }

    #[test]
    fn remote_browser_offscreen_canvas_renders_loading_and_folder_list_cleanly() {
        let (tx, _rx) = mpsc::channel();
        let st = RemoteBrowseState {
            dpi: 96,
            palette: FluentPalette::dark(),
            fonts: FluentFonts::new(96),
            cmd_tx: tx,
            latest_res: Arc::new(Mutex::new(None)),
            tls_prompt_slot: Arc::new(Mutex::new(None)),
            req_seq: AtomicU64::new(1),
            active_req_id: 1,
            connected_once: true,
            loading: false,
            spinner_deg: 45.0,
            current_rel: String::from("/volume1"),
            current_full_path: String::from("/volume1"),
            folders: vec![
                String::from("docker"),
                String::from("homes"),
                String::from("media"),
                String::from("projects"),
            ],
            error_msg: None,
            selected_idx: Some(2),
            scroll_y: 0,
            dragging_scroll: None,
            hovered: Some(BrowseHot::FolderRow(1)),
            pressed: None,
            tracking_mouse: false,
            chosen_path: None,
        };
        assert_eq!(st.target_return_path(), "/volume1/media");
        let cv = FluentCanvas::new(0, MODAL_W, MODAL_H).expect("offscreen modal canvas");
        st.paint_to_canvas(&cv);
        if let Ok(dir_str) = std::env::var("VELOMOUNT_VERIFY_UI_DIR") {
            let dir = std::path::PathBuf::from(dir_str);
            let _ = std::fs::create_dir_all(&dir);
            let _ = cv.save_rounded_window_png(
                &dir.join("remote_browser_dark.png"),
                8.0,
                Color::rgb(64, 64, 64),
            );
        }
    }
}
