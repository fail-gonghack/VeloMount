// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Shared security primitives used across SFTP, WebDAV, S3, and Cloud storage backends:
//! - Memory-zeroizing secret wrapper (`SecretString`)
//! - Remote path normalization & jail checking
//! - Malicious remote filename filtering (defending Windows Explorer against traversal,
//!   NTFS Alternate Data Streams, trailing dots/spaces, and Win32 reserved device names)
//! - HTTP/HTTPS endpoint validation

use core::fmt;

use zeroize::Zeroizing;

use crate::backend::{BackendError, BackendResult};

/// Memory-scrubbing wrapper for passwords, private keys, API secrets, and OAuth2 tokens.
///
/// Overwrites its underlying UTF-8 buffer with zeroes on drop and redacts `Debug` output.
#[derive(Clone)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(secret: impl Into<String>) -> Self {
        Self(Zeroizing::new(secret.into()))
    }

    #[inline]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(s: String) -> Self {
        Self::new(s)
    }
}

impl From<&str> for SecretString {
    fn from(s: &str) -> Self {
        Self::new(s)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

/// Outcome of validating a single directory entry filename received from a remote server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryNameCheck {
    /// Standard `"."` or `".."` entry returned by remote directory listing; skip silently.
    DotOrDotDot,
    /// Safe single-component filename for Windows WinFsp / Explorer exposure.
    Valid,
    /// Dangerous or malformed filename from server (traversal, ADS, control char, Win32 device); drop!
    Unsafe,
}

/// Strictly validates a single filename received from a remote storage server
/// before exposing it to Windows Explorer or caching it.
///
/// Defends against:
/// - `CVE-2018-20685` / `CVE-2019-6111` style directory traversal (`..`, `/`, `\`)
/// - NTFS Alternate Data Stream injection (`evil.txt:Zone.Identifier`)
/// - Win32 trailing dot/space canonicalization spoofing (`file.txt.`, `file.txt `)
/// - Windows reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`, `LPT1..9`)
pub fn check_remote_entry_name(name: &str) -> EntryNameCheck {
    if name == "." || name == ".." {
        return EntryNameCheck::DotOrDotDot;
    }
    if name.is_empty() || name.encode_utf16().count() > 255 {
        return EntryNameCheck::Unsafe;
    }
    if name.ends_with(' ') || name.ends_with('.') {
        return EntryNameCheck::Unsafe;
    }
    for ch in name.chars() {
        if (ch as u32) <= 0x1F
            || matches!(ch, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
        {
            return EntryNameCheck::Unsafe;
        }
    }

    // Check Windows reserved device names (with or without extension, e.g. `CON`, `NUL.txt`)
    let stem = name.split('.').next().unwrap_or(name);
    if is_windows_reserved_device(stem) {
        return EntryNameCheck::Unsafe;
    }

    EntryNameCheck::Valid
}

fn is_windows_reserved_device(stem: &str) -> bool {
    let upper = stem.trim().to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM\u{00B9}"
            | "COM\u{00B2}"
            | "COM\u{00B3}"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT\u{00B9}"
            | "LPT\u{00B2}"
            | "LPT\u{00B3}"
    )
}

/// Normalizes a configured remote base root directory (e.g. `"/home/user/data"` or `"/"`).
pub fn normalize_base_root(base_root: &str) -> BackendResult<String> {
    let trimmed = base_root.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return Ok(String::from("/"));
    }
    if trimmed.contains('\0') || trimmed.contains('\\') {
        return Err(BackendError::InvalidPath);
    }
    let mut out = String::new();
    for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
        if seg == "." || seg == ".." {
            return Err(BackendError::InvalidPath);
        }
        out.push('/');
        out.push_str(seg);
    }
    if out.is_empty() {
        Ok(String::from("/"))
    } else {
        Ok(out)
    }
}

/// Resolves a VFS relative path (`"/"` or `"/Docs/Readme.txt"`) strictly inside `base_root`,
/// rejecting any traversal segment (`"."`, `".."`, backslashes, NUL bytes, or unsafe components).
pub fn resolve_jailed_remote_path(base_root: &str, vfs_rel_path: &str) -> BackendResult<String> {
    if vfs_rel_path.is_empty()
        || !vfs_rel_path.starts_with('/')
        || vfs_rel_path.contains('\0')
        || vfs_rel_path.contains('\\')
    {
        return Err(BackendError::InvalidPath);
    }

    let mut full = if base_root == "/" {
        String::new()
    } else {
        base_root.to_string()
    };

    for seg in vfs_rel_path.split('/').filter(|s| !s.is_empty()) {
        if check_remote_entry_name(seg) != EntryNameCheck::Valid {
            return Err(BackendError::InvalidPath);
        }
        full.push('/');
        full.push_str(seg);
    }

    if full.is_empty() {
        full.push('/');
    }
    Ok(full)
}

/// Validates that a user-provided HTTP/HTTPS storage endpoint has a safe scheme (`http://` or `https://`),
/// a non-empty host, and contains no control characters or embedded whitespace.
pub fn validate_http_endpoint(raw: &str) -> BackendResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BackendError::InvalidPath);
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(BackendError::InvalidPath);
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| {
            if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
                Some(&trimmed[8..])
            } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
                Some(&trimmed[7..])
            } else {
                None
            }
        })
        .ok_or(BackendError::InvalidPath)?;

    let host_part = rest.split('/').next().unwrap_or("");
    if host_part.is_empty() || host_part.starts_with(':') {
        return Err(BackendError::InvalidPath);
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_http_endpoints_and_blocks_unsafe_schemes() {
        assert_eq!(
            validate_http_endpoint("https://dav.example.com/remote.php/dav/files/alice/").unwrap(),
            "https://dav.example.com/remote.php/dav/files/alice/"
        );
        assert_eq!(
            validate_http_endpoint("http://127.0.0.1:9000").unwrap(),
            "http://127.0.0.1:9000"
        );
        for bad in [
            "",
            "file:///C:/Windows/System32",
            "ftp://example.com/share",
            "https://",
            "https://example.com/bad\r\nheader",
            "https://example.com/has space",
        ] {
            assert_eq!(
                validate_http_endpoint(bad),
                Err(BackendError::InvalidPath),
                "expected `{bad:?}` to fail endpoint validation"
            );
        }
    }
}
