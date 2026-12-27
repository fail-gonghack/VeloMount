# `winfsp-dl`

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](../../LICENSE)

**Zero-SDK, zero-dependency, clean-room dynamic-loading FFI bindings and safe Rust `FileSystem` trait for the [WinFsp](https://github.com/winfsp/winfsp) Native API on Windows.**

`winfsp-dl` compiles with plain `cargo build` — **no WinFsp SDK headers (`.h`), no import libraries (`.lib`), no `LLVM`/`libclang`, and no `bindgen`** required at build time. At run time, it locates the user-installed `winfsp-x64.dll` via the Windows Registry (`HKLM\SOFTWARE\WOW6432Node\WinFsp\InstallDir`) or `WINFSP_DLL_PATH` and loads it safely via `LoadLibraryExW` with `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32` (preventing DLL hijacking).

## Why `winfsp-dl`?

- **Permissive `Apache-2.0` License:** Clean-room `#[repr(C)]` ABI definitions targeting the native UTF-16 `FSP_FILE_SYSTEM_INTERFACE` (bypassing the POSIX FUSE compatibility layer) with runtime dynamic loading under the WinFsp FLOSS Special Exception.
- **Zero External Crate Dependencies:** `[dependencies]` is completely empty — minimal compile times and zero supply-chain bloat.
- **Zero-`unsafe` Downstream Filesystems:** Every `extern "system" fn` callback boundary is wrapped in `std::panic::catch_unwind`, allowing downstream virtual filesystems to enforce **`#![forbid(unsafe_code)]`**.
- **Native UTF-16 Windows Semantics:** Direct `FSP_FILE_SYSTEM_INTERFACE` integration supporting both network drives (`WinFsp.Net`, `\server\share` UNC prefix) and local virtual disks (`WinFsp.Disk`), WinFsp V1 kernel metadata/security/volume-info caching, Windows 2-phase deletion (`can_delete` + `cleanup(DELETE)`), and multi-page `DirBuffer` marker pagination.
- **Graceful Runtime Detection:** `winfsp_dl::winfsp_api()` memoizes only successful loads (`OnceLock`), so applications can guide users to install WinFsp and mount immediately without restarting.

## Quick Start

Add `winfsp-dl` to your `Cargo.toml` (Windows target):

```toml
[dependencies]
winfsp-dl = "0.1"
```

Implement a `#![forbid(unsafe_code)]` filesystem by implementing `winfsp_dl::FileSystem`:

```rust
#![forbid(unsafe_code)]

use winfsp_dl::{
    DirBuffer, DirReadRequest, FileInfo, FileSystem, FileSystemHost, FspPath, FspResult,
    MountOptions, NtStatus, SecurityByName, VolumeInfo, FILE_ATTRIBUTE_ARCHIVE,
    FILE_ATTRIBUTE_DIRECTORY,
};

struct HelloHandle {
    is_dir: bool,
    dir_buf: DirBuffer,
}

struct HelloFs;

impl FileSystem for HelloFs {
    type FileContext = HelloHandle;

    fn get_volume_info(&self) -> FspResult<VolumeInfo> {
        Ok(VolumeInfo {
            total_size: 64 * 1024 * 1024,
            free_size: 64 * 1024 * 1024,
            volume_label: String::from("HelloFS"),
        })
    }

    fn get_security_by_name(&self, path: &FspPath<'_>) -> FspResult<SecurityByName<'_>> {
        if path.is_root() {
            Ok(SecurityByName::permissive(FILE_ATTRIBUTE_DIRECTORY))
        } else if path.to_utf8()?.eq_ignore_ascii_case(r"\hello.txt") {
            Ok(SecurityByName::permissive(FILE_ATTRIBUTE_ARCHIVE))
        } else {
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        }
    }

    fn open(&self, path: &FspPath<'_>, _opts: u32, _access: u32) -> FspResult<(HelloHandle, FileInfo)> {
        let is_dir = path.is_root();
        let info = FileInfo {
            file_attributes: if is_dir { FILE_ATTRIBUTE_DIRECTORY } else { FILE_ATTRIBUTE_ARCHIVE },
            file_size: if is_dir { 0 } else { 13 },
            ..FileInfo::default()
        };
        Ok((HelloHandle { is_dir, dir_buf: DirBuffer::new() }, info))
    }

    fn read(&self, ctx: &HelloHandle, offset: u64, buf: &mut [u8]) -> FspResult<usize> {
        if ctx.is_dir {
            return Err(NtStatus::FILE_IS_A_DIRECTORY);
        }
        let data = b"Hello WinFsp!";
        let start = offset.min(data.len() as u64) as usize;
        let n = buf.len().min(data.len() - start);
        buf[..n].copy_from_slice(&data[start..start + n]);
        Ok(n)
    }

    fn read_directory(&self, ctx: &HelloHandle, req: &mut DirReadRequest<'_>) -> FspResult<u32> {
        ctx.dir_buf.serve(req, |w| {
            let info = FileInfo {
                file_attributes: FILE_ATTRIBUTE_ARCHIVE,
                file_size: 13,
                ..FileInfo::default()
            };
            let _ = w.push_str("hello.txt", &info)?;
            Ok(())
        })
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut host = FileSystemHost::new(
        HelloFs,
        MountOptions::network("hellofs", "share").with_read_only(true),
    )?;
    let drive = host.mount(None)?; // Auto-assigns an available drive letter (e.g. Z:)
    println!("Mounted at {drive}\\");
    // ... wait for exit signal ...
    host.unmount();
    Ok(())
}
```

## Full In-Memory Filesystem Example (`memfs`)

A complete read/write NTFS-compatible in-memory filesystem (`#![forbid(unsafe_code)]`) with full CRUD, Unicode filenames, 2-phase deletion, rename cycles guard, and multi-page directory enumeration is included in `examples/memfs.rs`:

```powershell
# Run full live Windows drive-letter E2E self-test (requires WinFsp installed)
cargo run -p winfsp-dl --example memfs -- --self-test

# Mount an interactive in-memory drive on X:
cargo run -p winfsp-dl --example memfs -- X:
```

## Requirements

- **Build time:** Rust `1.95+` on Windows (`x86_64-pc-windows-msvc` or `x86_64-pc-windows-gnullvm`). No WinFsp SDK required.
- **Run time:** [WinFsp](https://winfsp.dev/rel/) installed on the host Windows machine (`winget install -e --id WinFsp.WinFsp`).

## License & WinFsp Attribution

Licensed under the **Apache License, Version 2.0** (`Apache-2.0`). See [LICENSE](../../LICENSE).

`winfsp-dl` dynamically links to the user-installed WinFsp runtime at run time in accordance with the WinFsp GPLv3 **FLOSS Special Exception**:

> WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos (https://github.com/winfsp/winfsp)

**Important Notice for Closed-Source / Proprietary Software:** `winfsp-dl` itself is licensed under `Apache-2.0`, but the WinFsp GPLv3 FLOSS Special Exception applies **exclusively to software distributed under a qualifying FOSS license** and prohibits combining WinFsp with proprietary/closed-source components. Any closed-source or proprietary application using `winfsp-dl` together with WinFsp requires a separate **WinFsp Commercial License** from the WinFsp author.
