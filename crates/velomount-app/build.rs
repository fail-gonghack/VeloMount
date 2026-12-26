// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust build script that generates VeloMount's multi-size Windows `.ico` icon
//! (16, 24, 32, 48, 64, 128, 256 px, SDF anti-aliased straight-alpha BGRA) and
//! ComCtl32 v6 / Per-Monitor DPI v2 application manifest, then embeds them into
//! `velomount.exe` via `.rc` resource compilation (`llvm-windres` / `windres` / `rc`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    let ico_path = out_dir.join("velomount.ico");
    let manifest_path = out_dir.join("velomount.manifest");
    let rc_path = out_dir.join("velomount.rc");

    let ico_bytes = generate_brand_ico(&[16, 24, 32, 48, 64, 128, 256]);
    fs::write(&ico_path, ico_bytes).expect("failed writing velomount.ico");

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

    let rc_src = "1 ICON \"velomount.ico\"\n1 24 \"velomount.manifest\"\n";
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

/// Generates a valid multi-size 32-bit ARGB Windows `.ico` file matching VeloMount's Cobalt Blue
/// rounded squircle badge + crisp white `'V'` drive glyph.
fn generate_brand_ico(sizes: &[u32]) -> Vec<u8> {
    let mut images: Vec<(u32, Vec<u8>)> = Vec::with_capacity(sizes.len());
    for &sz in sizes {
        images.push((sz, render_ico_dib(sz)));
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

fn sd_rounded_box(px: f32, py: f32, cx: f32, cy: f32, bx: f32, by: f32, r: f32) -> f32 {
    let qx = (px - cx).abs() - (bx - r);
    let qy = (py - cy).abs() - (by - r);
    let out_x = qx.max(0.0);
    let out_y = qy.max(0.0);
    (out_x * out_x + out_y * out_y).sqrt() + qx.max(qy).min(0.0) - r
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
    let dx = pax - bax * h;
    let dy = pay - bay * h;
    (dx * dx + dy * dy).sqrt()
}

fn render_ico_dib(size: u32) -> Vec<u8> {
    let w = size as i32;
    let h = size as i32;
    let xor_bytes = (size * size * 4) as usize;
    let mask_row_stride = (size.div_ceil(32) * 4) as usize;
    let and_bytes = mask_row_stride * (size as usize);

    let mut buf = Vec::with_capacity(40 + xor_bytes + and_bytes);
    // BITMAPINFOHEADER (40 bytes)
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

    let mut mask_rows = vec![0u8; and_bytes];
    let scale = 32.0 / (size as f32);
    // Analytical 1-pixel SDF anti-aliasing width in 32x32 logical coordinates.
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

            // Straight-alpha BGRA (required by Windows 32-bit ICO format)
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
