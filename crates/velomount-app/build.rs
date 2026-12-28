// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust build script that generates VeloMount's multi-size Windows `.ico` icons
//! (index 0: Cobalt `[V]` app icon 16..=256 px; indices 1..=12: Windows 11 Fluent slim 3D
//! Explorer drive icons with brand-inspired protocol corner badges 16..=128 px, 2×2 supersampled
//! analytical SDF straight-alpha BGRA) and ComCtl32 v6 / Per-Monitor DPI v2 application manifest,
//! then embeds them into `velomount.exe` via `.rc` resource compilation (`llvm-windres` / `windres` / `rc`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Copy)]
struct Rgba(f32, f32, f32, f32);

impl Rgba {
    const TRANSPARENT: Self = Self(0.0, 0.0, 0.0, 0.0);

    const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self(r as f32, g as f32, b as f32, 255.0)
    }

    const fn new(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self(r as f32, g as f32, b as f32, a as f32)
    }

    fn lerp(self, other: Self, t: f32) -> Self {
        let t = t.clamp(0.0, 1.0);
        Self(
            self.0 + (other.0 - self.0) * t,
            self.1 + (other.1 - self.1) * t,
            self.2 + (other.2 - self.2) * t,
            self.3 + (other.3 - self.3) * t,
        )
    }

    fn with_cov(self, cov: f32) -> Self {
        Self(
            self.0,
            self.1,
            self.2,
            (self.3 * cov.clamp(0.0, 1.0)).clamp(0.0, 255.0),
        )
    }
}

#[derive(Clone, Copy)]
enum BadgeGlyph {
    GoogleV,
    Cloud,
    OpenBox,
    LetterM,
    TerminalSsh,
    Globe,
    Bucket,
    ShareNodes,
    ServerStack,
    Arrows,
    LinkChain,
    Folder,
}

#[derive(Clone, Copy)]
enum DriveBadgeTheme {
    GoogleQuad,
    Solid {
        top: Rgba,
        bot: Rgba,
        fg: Rgba,
        led: Rgba,
    },
}

/// Ordered 1-based Win32 `ICON` resource table (IDs 2..=13 map to 0-based `DefaultIcon` indices 1..=12).
/// Must stay strictly aligned with `crates/velomount-app/src/drive_icon.rs::ICON_IDX_*` and
/// `crates/velomount-app/src/fluent_ui.rs::FluentCanvas::draw_protocol_tile`.
const DRIVE_ICON_SPECS: &[(u32, &str, DriveBadgeTheme, BadgeGlyph)] = &[
    (
        2,
        "drive_gdrive.ico",
        DriveBadgeTheme::GoogleQuad,
        BadgeGlyph::GoogleV,
    ),
    (
        3,
        "drive_onedrive.ico",
        DriveBadgeTheme::Solid {
            top: Rgba::rgb(44, 196, 250),
            bot: Rgba::rgb(0, 132, 214),
            fg: Rgba::rgb(255, 255, 255),
            led: Rgba::rgb(64, 206, 255),
        },
        BadgeGlyph::Cloud,
    ),
    (
        4,
        "drive_dropbox.ico",
        DriveBadgeTheme::Solid {
            top: Rgba::rgb(12, 92, 255),
            bot: Rgba::rgb(0, 48, 186),
            fg: Rgba::rgb(255, 255, 255),
            led: Rgba::rgb(78, 140, 255),
        },
        BadgeGlyph::OpenBox,
    ),
    (
        5,
        "drive_mega.ico",
        DriveBadgeTheme::Solid {
            top: Rgba::rgb(236, 40, 46),
            bot: Rgba::rgb(176, 18, 24),
            fg: Rgba::rgb(255, 255, 255),
            led: Rgba::rgb(245, 72, 78),
        },
        BadgeGlyph::LetterM,
    ),
    (
        6,
        "drive_webdav.ico",
        DriveBadgeTheme::Solid {
            top: Rgba::rgb(148, 86, 248),
            bot: Rgba::rgb(96, 38, 206),
            fg: Rgba::rgb(255, 255, 255),
            led: Rgba::rgb(176, 132, 255),
        },
        BadgeGlyph::Globe,
    ),
    (
        7,
        "drive_s3.ico",
        DriveBadgeTheme::Solid {
            top: Rgba::rgb(255, 148, 20),
            bot: Rgba::rgb(206, 84, 8),
            fg: Rgba::rgb(255, 255, 255),
            led: Rgba::rgb(255, 168, 56),
        },
        BadgeGlyph::Bucket,
    ),
    (
        8,
        "drive_sftp.ico",
        DriveBadgeTheme::Solid {
            top: Rgba::rgb(42, 54, 66),
            bot: Rgba::rgb(22, 30, 38),
            fg: Rgba::rgb(52, 232, 168),
            led: Rgba::rgb(52, 224, 162),
        },
        BadgeGlyph::TerminalSsh,
    ),
    (
        9,
        "drive_smb.ico",
        DriveBadgeTheme::Solid {
            top: Rgba::rgb(106, 112, 244),
            bot: Rgba::rgb(66, 60, 198),
            fg: Rgba::rgb(255, 255, 255),
            led: Rgba::rgb(148, 156, 255),
        },
        BadgeGlyph::ShareNodes,
    ),
    (
        10,
        "drive_nfs.ico",
        DriveBadgeTheme::Solid {
            top: Rgba::rgb(40, 188, 94),
            bot: Rgba::rgb(22, 128, 62),
            fg: Rgba::rgb(255, 255, 255),
            led: Rgba::rgb(78, 222, 132),
        },
        BadgeGlyph::ServerStack,
    ),
    (
        11,
        "drive_ftp.ico",
        DriveBadgeTheme::Solid {
            top: Rgba::rgb(24, 188, 170),
            bot: Rgba::rgb(12, 124, 114),
            fg: Rgba::rgb(255, 255, 255),
            led: Rgba::rgb(68, 220, 202),
        },
        BadgeGlyph::Arrows,
    ),
    (
        12,
        "drive_http.ico",
        DriveBadgeTheme::Solid {
            top: Rgba::rgb(16, 176, 208),
            bot: Rgba::rgb(12, 114, 146),
            fg: Rgba::rgb(255, 255, 255),
            led: Rgba::rgb(74, 212, 238),
        },
        BadgeGlyph::LinkChain,
    ),
    (
        13,
        "drive_local.ico",
        DriveBadgeTheme::Solid {
            top: Rgba::rgb(116, 126, 140),
            bot: Rgba::rgb(68, 76, 88),
            fg: Rgba::rgb(255, 255, 255),
            led: Rgba::rgb(172, 182, 196),
        },
        BadgeGlyph::Folder,
    ),
];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    let ico_path = out_dir.join("velomount.ico");
    let manifest_path = out_dir.join("velomount.manifest");
    let rc_path = out_dir.join("velomount.rc");

    let ico_bytes = generate_ico(&[16, 24, 32, 48, 64, 128, 256], render_app_ico_dib);
    fs::write(&ico_path, ico_bytes).expect("failed writing velomount.ico");

    let mut rc_src = String::from("1 ICON \"velomount.ico\"\n");
    for &(res_id, file_name, theme, glyph) in DRIVE_ICON_SPECS {
        let drive_ico = generate_ico(&[16, 24, 32, 48, 64, 128], |sz| {
            render_drive_ico_dib(sz, theme, glyph)
        });
        fs::write(out_dir.join(file_name), drive_ico)
            .unwrap_or_else(|e| panic!("failed writing {file_name}: {e}"));
        rc_src.push_str(&format!("{res_id} ICON \"{file_name}\"\n"));
    }

    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| String::from("0.1.0"));
    let asm_ver = format!("{pkg_ver}.0");
    let manifest_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="{asm_ver}" processorArchitecture="*" name="VeloMount.App" type="win32"/>
  <description>VeloMount Remote Storage Drive Mounter</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0" processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
"#
    );
    fs::write(&manifest_path, manifest_xml).expect("failed writing velomount.manifest");

    rc_src.push_str("1 24 \"velomount.manifest\"\n");
    fs::write(&rc_path, rc_src).expect("failed writing velomount.rc");

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "msvc" {
        let res_path = out_dir.join("velomount.res");
        let rc_tool = find_msvc_rc_exe();
        if let Some(rc_bin) = rc_tool {
            if try_run(
                &rc_bin,
                &[
                    "/nologo",
                    "/fo",
                    &res_path.to_string_lossy(),
                    &rc_path.to_string_lossy(),
                ],
                &out_dir,
            ) {
                println!("cargo:rustc-link-arg-bin=velomount={}", res_path.display());
            } else {
                println!("cargo:warning=rc.exe failed; building velomount.exe without embedded .rc icon");
            }
        } else {
            println!("cargo:warning=rc.exe not found; building velomount.exe without embedded .rc icon");
        }
    } else {
        let obj_path = out_dir.join("velomount_res.o");
        let compiled = ["llvm-windres", "windres", "x86_64-w64-mingw32-windres"]
            .iter()
            .any(|tool| {
                try_run(
                    tool,
                    &[
                        "-O",
                        "coff",
                        "-i",
                        &rc_path.to_string_lossy(),
                        "-o",
                        &obj_path.to_string_lossy(),
                    ],
                    &out_dir,
                )
            });
        if compiled {
            println!("cargo:rustc-link-arg-bin=velomount={}", obj_path.display());
        } else {
            println!("cargo:warning=windres/llvm-windres not found; building velomount.exe without embedded .rc icon");
        }
    }
}

fn find_msvc_rc_exe() -> Option<String> {
    if Command::new("rc.exe").arg("/?").output().is_ok() {
        return Some(String::from("rc.exe"));
    }
    let kits_root = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut versions: Vec<PathBuf> = fs::read_dir(&kits_root)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    versions.sort();
    for ver in versions.into_iter().rev() {
        let cand = ver.join("x64").join("rc.exe");
        if cand.is_file() {
            return Some(cand.to_string_lossy().into_owned());
        }
    }
    None
}

fn try_run(tool: &str, args: &[&str], cwd: &Path) -> bool {
    Command::new(tool)
        .args(args)
        .current_dir(cwd)
        .status()
        .is_ok_and(|st| st.success())
}

/// Packages a multi-size 32-bit ARGB Windows `.ico` file using `render_dib`.
fn generate_ico<F>(sizes: &[u32], render_dib: F) -> Vec<u8>
where
    F: Fn(u32) -> Vec<u8>,
{
    let mut images: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sizes.len());
    for &sz in sizes {
        images.push((sz, render_dib(sz)));
    }

    let count = images.len() as u16;
    let mut out = Vec::new();
    // ICONDIR header (6 bytes)
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(&1u16.to_le_bytes()); // type = ICON
    out.extend_from_slice(&count.to_le_bytes());

    let mut offset: u32 = 6 + (images.len() as u32) * 16;
    for (sz, dib) in &images {
        let dim_byte = if *sz >= 256 { 0u8 } else { *sz as u8 };
        out.push(dim_byte);
        out.push(dim_byte);
        out.push(0); // color count
        out.push(0); // reserved
        out.extend_from_slice(&1u16.to_le_bytes()); // planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bpp
        out.extend_from_slice(&(dib.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += dib.len() as u32;
    }

    for (_, dib) in images {
        out.extend_from_slice(&dib);
    }
    out
}

fn over(dst: Rgba, src: Rgba) -> Rgba {
    let sa = (src.3 / 255.0).clamp(0.0, 1.0);
    if sa <= 0.0 {
        return dst;
    }
    let da = (dst.3 / 255.0).clamp(0.0, 1.0);
    let oa = sa + da * (1.0 - sa);
    if oa <= 1e-6 {
        return Rgba::TRANSPARENT;
    }
    Rgba(
        (src.0 * sa + dst.0 * da * (1.0 - sa)) / oa,
        (src.1 * sa + dst.1 * da * (1.0 - sa)) / oa,
        (src.2 * sa + dst.2 * da * (1.0 - sa)) / oa,
        oa * 255.0,
    )
}

fn sd_rounded_box(px: f32, py: f32, cx: f32, cy: f32, bx: f32, by: f32, r: f32) -> f32 {
    let r = r.min(bx).min(by);
    let qx = (px - cx).abs() - (bx - r);
    let qy = (py - cy).abs() - (by - r);
    qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - r
}

fn sd_circle(px: f32, py: f32, cx: f32, cy: f32, r: f32) -> f32 {
    (px - cx).hypot(py - cy) - r
}

fn sd_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let pax = px - ax;
    let pay = py - ay;
    let bax = bx - ax;
    let bay = by - ay;
    let denom = bax * bax + bay * bay;
    let h = if denom > 0.0 {
        ((pax * bax + pay * bay) / denom).clamp(0.0, 1.0)
    } else {
        0.0
    };
    (pax - bax * h).hypot(pay - bay * h)
}

fn sd_trapezoid(px: f32, py: f32, cx: f32, cy: f32, r1: f32, r2: f32, he: f32) -> f32 {
    let x = (px - cx).abs();
    let y = py - cy;
    let k1x = r2;
    let k1y = he;
    let k2x = r2 - r1;
    let k2y = 2.0 * he;
    let ca_x = x - x.min(if y < 0.0 { r1 } else { r2 });
    let ca_y = y.abs() - he;
    let t = (((k1x - x) * k2x + (k1y - y) * k2y) / (k2x * k2x + k2y * k2y)).clamp(0.0, 1.0);
    let cb_x = x - k1x + k2x * t;
    let cb_y = y - k1y + k2y * t;
    let s = if cb_x < 0.0 && ca_y < 0.0 { -1.0 } else { 1.0 };
    s * (ca_x * ca_x + ca_y * ca_y)
        .min(cb_x * cb_x + cb_y * cb_y)
        .sqrt()
}

fn cov_fill(d: f32, aa: f32) -> f32 {
    (0.5 - d / aa).clamp(0.0, 1.0)
}

fn cov_stroke(d: f32, hw: f32, aa: f32) -> f32 {
    (0.5 - (d.abs() - hw) / aa).clamp(0.0, 1.0)
}

fn write_dib_header(buf: &mut Vec<u8>, size: u32, xor_bytes: usize) {
    let w = size as i32;
    let h = size as i32;
    buf.extend_from_slice(&40u32.to_le_bytes()); // biSize
    buf.extend_from_slice(&w.to_le_bytes()); // biWidth
    buf.extend_from_slice(&(h * 2).to_le_bytes()); // biHeight (XOR + AND)
    buf.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    buf.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    buf.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
    buf.extend_from_slice(&(xor_bytes as u32).to_le_bytes()); // biSizeImage
    buf.extend_from_slice(&0i32.to_le_bytes()); // biXPelsPerMeter
    buf.extend_from_slice(&0i32.to_le_bytes()); // biYPelsPerMeter
    buf.extend_from_slice(&0u32.to_le_bytes()); // biClrUsed
    buf.extend_from_slice(&0u32.to_le_bytes()); // biClrImportant
}

fn render_app_ico_dib(size: u32) -> Vec<u8> {
    let w = size as i32;
    let h = size as i32;
    let xor_bytes = (size * size * 4) as usize;
    let mask_row_stride = (size.div_ceil(32) * 4) as usize;
    let and_bytes = mask_row_stride * (size as usize);

    let mut buf = Vec::with_capacity(40 + xor_bytes + and_bytes);
    write_dib_header(&mut buf, size, xor_bytes);

    let mut mask_rows = vec![0u8; and_bytes];
    let scale = 32.0 / (size as f32);
    let aa = scale.max(0.18);

    // Bottom-up straight-alpha BGRA rows (y = h - 1 down to 0)
    for row_idx in 0..h {
        let y = h - 1 - row_idx;
        let fy = (y as f32 + 0.5) * scale;
        let grad_t = ((fy - 2.0) / 28.0).clamp(0.0, 1.0);
        // Fluent Cobalt Blue vertical gradient (#2678FF -> #1454D6)
        let bg_r = 38.0 + (20.0 - 38.0) * grad_t;
        let bg_g = 120.0 + (84.0 - 120.0) * grad_t;
        let bg_b = 255.0 + (214.0 - 255.0) * grad_t;

        for x in 0..w {
            let fx = (x as f32 + 0.5) * scale;
            // Rounded squircle spanning [2..30] x [2..30] with smooth 6.4 corner radius
            let d_badge = sd_rounded_box(fx, fy, 16.0, 16.0, 14.0, 14.0, 6.4);
            let badge_cov = (0.5 - d_badge / aa).clamp(0.0, 1.0);

            if badge_cov <= 0.0 {
                buf.extend_from_slice(&[0, 0, 0, 0]);
                let byte_idx = (row_idx as usize) * mask_row_stride + (x as usize) / 8;
                mask_rows[byte_idx] |= 0x80 >> (x % 8);
                continue;
            }

            // Crisp white 'V' emblem + horizontal drive bar with rounded caps
            let d_left = sd_segment(fx, fy, 9.2, 7.8, 16.0, 19.0) - 1.62;
            let d_right = sd_segment(fx, fy, 16.0, 19.0, 22.8, 7.8) - 1.62;
            let d_bar = sd_segment(fx, fy, 8.8, 24.2, 23.2, 24.2) - 1.38;
            let d_glyph = d_left.min(d_right).min(d_bar);
            let glyph_cov = (0.5 - d_glyph / aa).clamp(0.0, 1.0);

            // Subtle crisp inner highlight along the top edge of the squircle
            let rim_band = (1.0 - ((d_badge + 0.7).abs() / 0.9)).clamp(0.0, 1.0);
            let top_rim = rim_band * (1.0 - grad_t * 1.4).clamp(0.0, 1.0) * 0.16;

            let r = (bg_r * (1.0 - top_rim) + 255.0 * top_rim) * (1.0 - glyph_cov)
                + 255.0 * glyph_cov;
            let g = (bg_g * (1.0 - top_rim) + 255.0 * top_rim) * (1.0 - glyph_cov)
                + 255.0 * glyph_cov;
            let b = (bg_b * (1.0 - top_rim) + 255.0 * top_rim) * (1.0 - glyph_cov)
                + 255.0 * glyph_cov;
            let a = (badge_cov * 255.0).round().clamp(0.0, 255.0) as u8;

            buf.push(b.round().clamp(0.0, 255.0) as u8);
            buf.push(g.round().clamp(0.0, 255.0) as u8);
            buf.push(r.round().clamp(0.0, 255.0) as u8);
            buf.push(a);

            if a < 128 {
                let byte_idx = (row_idx as usize) * mask_row_stride + (x as usize) / 8;
                mask_rows[byte_idx] |= 0x80 >> (x % 8);
            }
        }
    }

    buf.extend_from_slice(&mask_rows);
    buf
}

fn sd_diamond(px: f32, py: f32, cx: f32, cy: f32, rx: f32, ry: f32) -> f32 {
    let dx = (px - cx).abs() / rx;
    let dy = (py - cy).abs() / ry;
    (dx + dy - 1.0) * (rx * ry) / rx.hypot(ry)
}

fn sd_badge_glyph(fx: f32, fy: f32, bx: f32, by: f32, glyph: BadgeGlyph, size: u32) -> f32 {
    let lx = fx - bx;
    let ly = fy - by;
    let t = if size <= 16 { 0.85 } else { 0.68 };
    match glyph {
        BadgeGlyph::GoogleV => {
            let d1 = sd_segment(lx, ly, -2.35, -1.75, 0.0, 2.05) - (t * 1.12);
            let d2 = sd_segment(lx, ly, 0.0, 2.05, 2.35, -1.75) - (t * 1.12);
            d1.min(d2)
        }
        BadgeGlyph::Cloud => {
            let base = sd_rounded_box(lx, ly, 0.1, 1.15, 2.75, 1.15, 1.15);
            let c1 = sd_circle(lx, ly, -1.35, 0.25, 1.55);
            let c2 = sd_circle(lx, ly, 0.55, -0.55, 1.95);
            let c3 = sd_circle(lx, ly, 2.0, 0.55, 1.25);
            base.min(c1).min(c2).min(c3)
        }
        BadgeGlyph::OpenBox => {
            let top_d = sd_diamond(lx, ly, 0.0, -1.25, 2.75, 1.55) - 0.15;
            let bot_l = sd_segment(lx, ly, -2.4, 0.45, -0.35, 1.85) - (t * 1.05);
            let bot_r = sd_segment(lx, ly, 2.4, 0.45, 0.35, 1.85) - (t * 1.05);
            let bot_c = sd_diamond(lx, ly, 0.0, 1.55, 1.75, 1.05) - 0.1;
            top_d.min(bot_l).min(bot_r).min(bot_c)
        }
        BadgeGlyph::LetterM => {
            let l_bar = sd_segment(lx, ly, -2.45, 2.15, -2.45, -2.05) - (t * 1.05);
            let r_bar = sd_segment(lx, ly, 2.45, 2.15, 2.45, -2.05) - (t * 1.05);
            let dl = sd_segment(lx, ly, -2.35, -1.95, 0.0, 0.65) - t;
            let dr = sd_segment(lx, ly, 0.0, 0.65, 2.35, -1.95) - t;
            l_bar.min(r_bar).min(dl).min(dr)
        }
        BadgeGlyph::TerminalSsh => {
            let g1 = sd_segment(lx, ly, -2.45, -1.75, -0.35, 0.0) - (t * 1.05);
            let g2 = sd_segment(lx, ly, -2.45, 1.75, -0.35, 0.0) - (t * 1.05);
            let us = sd_segment(lx, ly, 0.45, 1.75, 2.75, 1.75) - t;
            g1.min(g2).min(us)
        }
        BadgeGlyph::Globe => {
            let ring = sd_circle(lx, ly, 0.0, 0.0, 2.75).abs() - (t * 0.85);
            let eq = sd_segment(lx, ly, -2.55, 0.0, 2.55, 0.0) - (t * 0.72);
            let mer = sd_segment(lx, ly, 0.0, -2.55, 0.0, 2.55) - (t * 0.72);
            ring.min(eq).min(mer)
        }
        BadgeGlyph::Bucket => {
            let b1 = sd_rounded_box(lx, ly, 0.0, -1.85, 2.45, 0.75, 0.75);
            let b2 = sd_rounded_box(lx, ly, 0.0, 0.0, 2.45, 0.75, 0.75);
            let b3 = sd_rounded_box(lx, ly, 0.0, 1.85, 2.45, 0.75, 0.75);
            b1.min(b2).min(b3)
        }
        BadgeGlyph::ShareNodes => {
            let c1 = sd_circle(lx, ly, -1.9, 0.0, 1.0);
            let c2 = sd_circle(lx, ly, 1.75, -1.75, 1.0);
            let c3 = sd_circle(lx, ly, 1.75, 1.75, 1.0);
            let e1 = sd_segment(lx, ly, -1.2, -0.3, 1.1, -1.4) - (t * 0.75);
            let e2 = sd_segment(lx, ly, -1.2, 0.3, 1.1, 1.4) - (t * 0.75);
            c1.min(c2).min(c3).min(e1).min(e2)
        }
        BadgeGlyph::ServerStack => {
            let r1 = sd_rounded_box(lx, ly, 0.0, -1.35, 2.65, 0.95, 0.55);
            let r2 = sd_rounded_box(lx, ly, 0.0, 1.35, 2.65, 0.95, 0.55);
            r1.min(r2)
        }
        BadgeGlyph::Arrows => {
            let a1 = sd_segment(lx, ly, -2.4, -1.15, 2.3, -1.15) - (t * 0.85);
            let a1h = sd_segment(lx, ly, 1.0, -2.35, 2.35, -1.15) - (t * 0.82);
            let a2 = sd_segment(lx, ly, -2.3, 1.25, 2.4, 1.25) - (t * 0.85);
            let a2h = sd_segment(lx, ly, -1.0, 2.45, -2.35, 1.25) - (t * 0.82);
            a1.min(a1h).min(a2).min(a2h)
        }
        BadgeGlyph::LinkChain => {
            let l1 = sd_rounded_box(lx, ly, -1.1, 0.0, 1.8, 1.1, 1.1).abs() - (t * 0.75);
            let l2 = sd_rounded_box(lx, ly, 1.1, 0.0, 1.8, 1.1, 1.1).abs() - (t * 0.75);
            l1.min(l2)
        }
        BadgeGlyph::Folder => {
            let tab = sd_rounded_box(lx, ly, -1.2, -1.65, 1.35, 0.75, 0.45);
            let body = sd_rounded_box(lx, ly, 0.0, 0.45, 2.65, 1.75, 0.65);
            tab.min(body)
        }
    }
}

fn sample_drive_icon(
    fx: f32,
    fy: f32,
    aa: f32,
    size: u32,
    theme: DriveBadgeTheme,
    glyph: BadgeGlyph,
) -> Rgba {
    let mut px = Rgba::TRANSPARENT;

    // 1. Subtle ground contact shadow
    let d_sh = sd_rounded_box(fx, fy, 15.8, 25.4, 12.2, 0.9, 0.9);
    px = over(px, Rgba::new(0, 0, 0, 38).with_cov(cov_fill(d_sh, aa * 1.8)));

    // 2. Sleek flatter matte-silver Windows 11 top housing (aligned with native local drives)
    let d_top = sd_trapezoid(fx, fy, 15.8, 17.5, 10.6, 13.4, 2.85) - 0.75;
    let t_top = ((fy - 14.0) / 6.8).clamp(0.0, 1.0);
    let top_col = Rgba::rgb(218, 223, 230).lerp(Rgba::rgb(176, 183, 192), t_top);
    px = over(px, top_col.with_cov(cov_fill(d_top, aa)));
    px = over(
        px,
        Rgba::new(115, 124, 136, 95).with_cov(cov_stroke(d_top, 0.28, aa)),
    );

    // 3. Slim dark anodized front bezel
    let d_front = sd_rounded_box(fx, fy, 15.8, 22.3, 14.0, 2.55, 1.15);
    let t_fr = ((fy - 19.7) / 5.2).clamp(0.0, 1.0);
    let fr_col = Rgba::rgb(82, 87, 94).lerp(Rgba::rgb(54, 58, 64), t_fr);
    px = over(px, fr_col.with_cov(cov_fill(d_front, aa)));

    // Subtle specular highlight along top edge of bezel lip
    let d_hl = sd_segment(fx, fy, 3.2, 20.0, 28.4, 20.0) - 0.25;
    px = over(px, Rgba::new(255, 255, 255, 72).with_cov(cov_fill(d_hl, aa)));

    // Brand-colored activity LED on left
    let led_col = match theme {
        DriveBadgeTheme::GoogleQuad => Rgba::rgb(52, 192, 102),
        DriveBadgeTheme::Solid { led, .. } => led,
    };
    let d_led = sd_circle(fx, fy, 5.6, 22.4, 1.05);
    px = over(px, led_col.with_cov(cov_fill(d_led, aa)));

    // 4. Clean floating upper-right rounded brand badge (soft Fluent shadow, no dark halo ring)
    let bx = 23.2;
    let by = 12.2;
    let br = if size <= 16 { 6.2 } else { 5.9 };
    let d_bsh = sd_rounded_box(fx, fy - 0.7, bx, by, br, br, 2.6);
    px = over(px, Rgba::new(0, 0, 0, 52).with_cov(cov_fill(d_bsh, aa * 1.8)));

    let d_badge = sd_rounded_box(fx, fy, bx, by, br, br, 2.6);
    let c_badge = cov_fill(d_badge, aa);
    if c_badge > 0.0 {
        let badge_col = match theme {
            DriveBadgeTheme::GoogleQuad => {
                let tx = ((fx - (bx - aa * 0.6)) / (aa * 1.2)).clamp(0.0, 1.0);
                let ty = ((fy - (by - aa * 0.6)) / (aa * 1.2)).clamp(0.0, 1.0);
                let top_row = Rgba::rgb(50, 130, 246).lerp(Rgba::rgb(232, 64, 52), tx);
                let bot_row = Rgba::rgb(38, 168, 84).lerp(Rgba::rgb(240, 174, 0), tx);
                top_row.lerp(bot_row, ty)
            }
            DriveBadgeTheme::Solid { top, bot, .. } => {
                let bt = ((fy - (by - br)) / (br * 2.0)).clamp(0.0, 1.0);
                top.lerp(bot, bt)
            }
        };
        px = over(px, badge_col.with_cov(c_badge));
        let rim = (1.0 - ((d_badge + 0.42).abs() / 0.6)).clamp(0.0, 1.0);
        let top_fade = 1.0 - ((fy - (by - br)) / (br * 1.4)).clamp(0.0, 1.0);
        px = over(
            px,
            Rgba::new(255, 255, 255, 45).with_cov(rim * top_fade * c_badge),
        );
    }

    // 5. Distinct iconic service symbol matched 1:1 with VeloMount Dashboard tiles
    let fg_col = match theme {
        DriveBadgeTheme::GoogleQuad => Rgba::rgb(255, 255, 255),
        DriveBadgeTheme::Solid { fg, .. } => fg,
    };
    let d_g = sd_badge_glyph(fx, fy, bx, by, glyph, size);
    if matches!(theme, DriveBadgeTheme::GoogleQuad) {
        let d_gs = sd_badge_glyph(fx, fy - 0.4, bx, by, glyph, size) - 0.25;
        px = over(
            px,
            Rgba::new(16, 22, 30, 88).with_cov(cov_fill(d_gs, aa * 1.3)),
        );
    }
    px = over(px, fg_col.with_cov(cov_fill(d_g, aa)));

    px
}

fn render_drive_ico_dib(size: u32, theme: DriveBadgeTheme, glyph: BadgeGlyph) -> Vec<u8> {
    let w = size as i32;
    let h = size as i32;
    let xor_bytes = (size * size * 4) as usize;
    let mask_row_stride = (size.div_ceil(32) * 4) as usize;
    let and_bytes = mask_row_stride * (size as usize);

    let mut buf = Vec::with_capacity(40 + xor_bytes + and_bytes);
    write_dib_header(&mut buf, size, xor_bytes);

    let mut mask_rows = vec![0u8; and_bytes];
    let scale = 32.0 / (size as f32);
    let aa = scale.max(0.16);
    let sub = [-0.25f32, 0.25f32];

    // Bottom-up straight-alpha BGRA rows (2×2 supersampled for crisp 16px/48px edges)
    for row_idx in 0..h {
        let y = h - 1 - row_idx;
        for x in 0..w {
            let (mut pr, mut pg, mut pb, mut pa) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
            for &sy in &sub {
                for &sx in &sub {
                    let fx = (x as f32 + 0.5 + sx) * scale;
                    let fy = (y as f32 + 0.5 + sy) * scale;
                    let c = sample_drive_icon(fx, fy, aa, size, theme, glyph);
                    let a = c.3 / 255.0;
                    pr += c.0 * a;
                    pg += c.1 * a;
                    pb += c.2 * a;
                    pa += a;
                }
            }
            let avg_a = (pa * 0.25).clamp(0.0, 1.0);
            let (r, g, b) = if avg_a > 1e-6 {
                (
                    ((pr * 0.25) / avg_a).round().clamp(0.0, 255.0) as u8,
                    ((pg * 0.25) / avg_a).round().clamp(0.0, 255.0) as u8,
                    ((pb * 0.25) / avg_a).round().clamp(0.0, 255.0) as u8,
                )
            } else {
                (0, 0, 0)
            };
            let a = (avg_a * 255.0).round().clamp(0.0, 255.0) as u8;

            buf.push(b);
            buf.push(g);
            buf.push(r);
            buf.push(a);

            if a < 128 {
                let byte_idx = (row_idx as usize) * mask_row_stride + (x as usize) / 8;
                mask_rows[byte_idx] |= 0x80 >> (x % 8);
            }
        }
    }

    buf.extend_from_slice(&mask_rows);
    buf
}
