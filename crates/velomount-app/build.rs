// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust build script that generates VeloMount's multi-size Windows `.ico` icon
//! (16x16, 32x32, 48x48) and ComCtl32 v6 / Per-Monitor DPI v2 application manifest,
//! then embeds them into `velomount.exe` via `.rc` resource compilation (`llvm-windres` / `windres` / `rc`).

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

    let ico_bytes = generate_brand_ico(&[16, 32, 48]);
    fs::write(&ico_path, ico_bytes).expect("failed writing velomount.ico");

    let manifest_xml = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="0.1.1.0" processorArchitecture="*" name="VeloMount.App" type="win32"/>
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
"#;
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

    // Bottom-up BGRA rows (y = h - 1 down to 0)
    for row_idx in 0..h {
        let y = h - 1 - row_idx;
        let fy = (y as f32 + 0.5) * (32.0 / size as f32);
        for x in 0..w {
            let fx = (x as f32 + 0.5) * (32.0 / size as f32);
            let inside_bounds = (2.0..30.0).contains(&fx) && (2.0..30.0).contains(&fy);
            let mut opaque = inside_bounds;
            if opaque {
                let cx = if fx < 6.5 {
                    6.5 - fx
                } else if fx > 25.5 {
                    fx - 25.5
                } else {
                    0.0
                };
                let cy = if fy < 6.5 {
                    6.5 - fy
                } else if fy > 25.5 {
                    fy - 25.5
                } else {
                    0.0
                };
                if cx * cx + cy * cy > 20.25 {
                    opaque = false;
                }
            }

            if !opaque {
                buf.extend_from_slice(&[0, 0, 0, 0]);
                let byte_idx = (row_idx as usize) * mask_row_stride + (x as usize) / 8;
                mask_rows[byte_idx] |= 0x80 >> (x % 8);
            } else {
                let in_drive_bar = (22.5..=25.5).contains(&fy) && (7.5..=24.5).contains(&fx);
                let v_half = (20.5 - fy).max(0.0) * 0.5;
                let in_left_leg = (6.5..=20.5).contains(&fy) && (fx - (15.5 - v_half)).abs() <= 1.65;
                let in_right_leg =
                    (6.5..=20.5).contains(&fy) && (fx - (16.5 + v_half)).abs() <= 1.65;

                if in_drive_bar || in_left_leg || in_right_leg {
                    buf.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]); // Opaque White
                } else {
                    buf.extend_from_slice(&[0xF5, 0x66, 0x1E, 0xFF]); // Cobalt Blue #1E66F5 (BGRA)
                }
            }
        }
    }

    buf.extend_from_slice(&mask_rows);
    buf
}
