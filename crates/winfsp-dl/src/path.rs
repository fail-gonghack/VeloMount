// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Zero-copy UTF-16 path view over null-terminated `PWSTR` paths from the Windows kernel.

use core::fmt;
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;

use crate::status::{FspResult, NtStatus};

const BACKSLASH: u16 = b'\\' as u16;

/// Borrowed UTF-16 path slice (excluding any trailing null terminator).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FspPath<'a>(&'a [u16]);

impl<'a> FspPath<'a> {
    /// Wraps an existing UTF-16 slice, stripping a trailing `0` terminator if present.
    #[inline]
    pub fn from_u16_slice(slice: &'a [u16]) -> Self {
        let trimmed = match slice.iter().position(|&c| c == 0) {
            Some(idx) => &slice[..idx],
            None => slice,
        };
        Self(trimmed)
    }

    /// Borrows a null-terminated `PWSTR` provided by WinFsp without heap allocation.
    ///
    /// # Safety
    /// If `ptr` is non-null, it must point to a valid null-terminated UTF-16 string
    /// that outlives `'a`.
    #[inline]
    pub(crate) unsafe fn from_pwstr(ptr: *const u16) -> Option<Self> {
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        Some(Self(unsafe { core::slice::from_raw_parts(ptr, len) }))
    }

    /// Returns the raw UTF-16 code units (without a trailing null terminator).
    #[inline]
    pub const fn as_u16_slice(&self) -> &'a [u16] {
        self.0
    }

    /// Returns `true` if the path contains zero UTF-16 code units.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns `true` if this path represents the volume root (`"\"` or empty).
    #[inline]
    pub fn is_root(&self) -> bool {
        let stripped = trim_trailing_slashes(self.0);
        stripped.is_empty() || stripped == [BACKSLASH]
    }

    /// Splits `\parent\child` into `(parent_path, child_name_utf16)` with zero heap allocation.
    ///
    /// Returns `None` for the root path (`"\"`).
    /// For a bare single-component name (`"file.txt"`), returns `(FspPath(&[]), "file.txt")`.
    pub fn parent_and_name(&self) -> Option<(FspPath<'a>, &'a [u16])> {
        let clean = trim_trailing_slashes(self.0);
        if clean.is_empty() || clean == [BACKSLASH] {
            return None;
        }
        match clean.iter().rposition(|&c| c == BACKSLASH) {
            Some(0) => Some((FspPath(&clean[..1]), &clean[1..])),
            Some(idx) => Some((FspPath(&clean[..idx]), &clean[idx + 1..])),
            None => Some((FspPath(&[]), clean)),
        }
    }

    /// Iterates over non-empty `\`-separated UTF-16 path components without allocating.
    pub fn components(&self) -> impl Iterator<Item = &'a [u16]> {
        self.0
            .split(|&c| c == BACKSLASH)
            .filter(|seg| !seg.is_empty())
    }

    /// Converts the UTF-16 path into an owned `OsString` (preserving unpaired surrogates).
    pub fn to_os_string(&self) -> OsString {
        OsString::from_wide(self.0)
    }

    /// Converts the UTF-16 path into strict UTF-8, returning `NtStatus::OBJECT_NAME_INVALID`
    /// if the path contains unpaired UTF-16 surrogates.
    pub fn to_utf8(&self) -> FspResult<String> {
        String::from_utf16(self.0).map_err(|_| NtStatus::OBJECT_NAME_INVALID)
    }

    /// Converts the UTF-16 path into a lossy UTF-8 `String` for logging and diagnostics.
    pub fn to_string_lossy(&self) -> String {
        String::from_utf16_lossy(self.0)
    }
}

#[inline]
fn trim_trailing_slashes(mut s: &[u16]) -> &[u16] {
    while s.len() > 1 && s.last().copied() == Some(BACKSLASH) {
        s = &s[..s.len() - 1];
    }
    s
}

impl fmt::Debug for FspPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FspPath({:?})", self.to_string_lossy())
    }
}

impl fmt::Display for FspPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_string_lossy())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn root_and_parent_splitting() {
        let root_u16 = wide("\\");
        let root = FspPath::from_u16_slice(&root_u16);
        assert!(root.is_root());
        assert!(root.parent_and_name().is_none());

        let top_u16 = wide("\\hello.txt");
        let top = FspPath::from_u16_slice(&top_u16);
        assert!(!top.is_root());
        let (parent, name) = top.parent_and_name().unwrap();
        assert!(parent.is_root());
        assert_eq!(String::from_utf16(name).unwrap(), "hello.txt");

        let nested_u16 = wide("\\a\\b\\c.bin\\");
        let nested = FspPath::from_u16_slice(&nested_u16);
        let (parent2, name2) = nested.parent_and_name().unwrap();
        assert_eq!(parent2.to_utf8().unwrap(), "\\a\\b");
        assert_eq!(String::from_utf16(name2).unwrap(), "c.bin");

        let comps: Vec<String> = nested
            .components()
            .map(|c| String::from_utf16(c).unwrap())
            .collect();
        assert_eq!(comps, vec!["a", "b", "c.bin"]);
    }

    #[test]
    fn unpaired_surrogate_returns_object_name_invalid() {
        let invalid = [b'\\' as u16, 0xD800, b'a' as u16];
        let p = FspPath::from_u16_slice(&invalid);
        assert_eq!(p.to_utf8(), Err(NtStatus::OBJECT_NAME_INVALID));
    }
}
