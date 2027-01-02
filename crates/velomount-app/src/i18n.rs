// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Embedded JSON localization engine (`locales/*.json`) with zero external dependencies,
//! automatic Windows UI language detection (`GetUserDefaultUILanguage`), live switching,
//! and automatic fallback to the canonical English (`en`) catalog.
//!
//! Adding a new language later requires only:
//! 1. Copying `locales/en.json` to `locales/<code>.json` and translating the values.
//! 2. Adding one `LocaleMeta` entry to `SUPPORTED_LOCALES` (and a `PRIMARYLANGID` arm in
//!    `detect_system_locale_code` for OS auto-detection).

use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};

use crate::win32_ui::GetUserDefaultUILanguage;

/// Special persisted setting value meaning "follow Windows UI language automatically".
pub const LANG_AUTO: &str = "auto";
/// Canonical fallback locale code.
pub const FALLBACK_LOCALE: &str = "en";

/// Metadata for a compiled-in locale catalog (parsed lazily on first lookup).
#[derive(Clone, Copy, Debug)]
pub struct LocaleMeta {
    pub code: &'static str,
    pub native_name: &'static str,
    pub raw_json: &'static str,
    cache: &'static OnceLock<HashMap<String, String>>,
}

static CATALOG_EN: OnceLock<HashMap<String, String>> = OnceLock::new();
static CATALOG_KO: OnceLock<HashMap<String, String>> = OnceLock::new();
static CATALOG_JA: OnceLock<HashMap<String, String>> = OnceLock::new();
static CATALOG_ZH_CN: OnceLock<HashMap<String, String>> = OnceLock::new();
static CATALOG_ZH_TW: OnceLock<HashMap<String, String>> = OnceLock::new();

/// All compiled-in UI languages. Keep `en` as the canonical fallback.
pub const SUPPORTED_LOCALES: &[LocaleMeta] = &[
    LocaleMeta {
        code: "en",
        native_name: "English",
        raw_json: include_str!("../locales/en.json"),
        cache: &CATALOG_EN,
    },
    LocaleMeta {
        code: "ko",
        native_name: "한국어",
        raw_json: include_str!("../locales/ko.json"),
        cache: &CATALOG_KO,
    },
    LocaleMeta {
        code: "ja",
        native_name: "日本語",
        raw_json: include_str!("../locales/ja.json"),
        cache: &CATALOG_JA,
    },
    LocaleMeta {
        code: "zh-CN",
        native_name: "简体中文",
        raw_json: include_str!("../locales/zh-CN.json"),
        cache: &CATALOG_ZH_CN,
    },
    LocaleMeta {
        code: "zh-TW",
        native_name: "繁體中文",
        raw_json: include_str!("../locales/zh-TW.json"),
        cache: &CATALOG_ZH_TW,
    },
];

static ACTIVE_STATE: OnceLock<RwLock<ActiveLang>> = OnceLock::new();

#[derive(Clone, Debug)]
struct ActiveLang {
    /// Persisted preference (`"auto"` or a locale code such as `"en"`, `"ko"`, `"ja"`).
    preference: String,
    /// Resolved active locale code in `SUPPORTED_LOCALES`.
    resolved: &'static str,
}

/// Lazily parses and caches a single locale catalog on first access so unused languages
/// consume zero heap memory while VeloMount idles in the system tray.
fn catalog_for(locale_code: &str) -> Option<&'static HashMap<String, String>> {
    let loc = SUPPORTED_LOCALES.iter().find(|l| l.code == locale_code)?;
    Some(loc.cache.get_or_init(|| {
        serde_json::from_str(loc.raw_json)
            .unwrap_or_else(|e| panic!("invalid locale JSON for '{}': {e}", loc.code))
    }))
}

fn active_state() -> &'static RwLock<ActiveLang> {
    ACTIVE_STATE.get_or_init(|| {
        RwLock::new(ActiveLang {
            preference: String::from(LANG_AUTO),
            resolved: detect_system_locale_code(),
        })
    })
}

/// Maps a Win32 `LANGID` (`GetUserDefaultUILanguage`) to the best matching compiled-in locale code.
///
/// Distinguishes Simplified Chinese (`zh-CN` / `zh-SG` / `zh-Hans`) from Traditional Chinese
/// (`zh-TW` / `zh-HK` / `zh-MO` / `zh-Hant`), plus Korean (`ko`) and Japanese (`ja`).
pub(crate) fn locale_code_for_win32_lang_id(lang_id: u16) -> &'static str {
    let primary = lang_id & 0x03FF;
    let sub = (lang_id >> 10) & 0x3F;
    match primary {
        0x12 => "ko", // LANG_KOREAN
        0x11 => "ja", // LANG_JAPANESE
        0x04 if matches!(sub, 0x00 | 0x02 | 0x04) => "zh-CN", // Simplified (Neutral / PRC / Singapore)
        0x04 if matches!(sub, 0x01 | 0x03 | 0x05 | 0x1F) => "zh-TW", // Traditional (Taiwan / HK / Macau / Hant)
        _ => FALLBACK_LOCALE,
    }
}

/// Detects the best matching compiled-in locale code from the current Windows user's UI language.
pub fn detect_system_locale_code() -> &'static str {
    let lang_id = unsafe { GetUserDefaultUILanguage() };
    locale_code_for_win32_lang_id(lang_id)
}

/// Normalizes a persisted language preference (`"auto"` or a known locale code; unknown falls back to `"auto"`).
pub fn normalize_preference(pref: &str) -> String {
    let trimmed = pref.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(LANG_AUTO) {
        return String::from(LANG_AUTO);
    }
    for loc in SUPPORTED_LOCALES {
        if loc.code.eq_ignore_ascii_case(trimmed) {
            return String::from(loc.code);
        }
    }
    String::from(LANG_AUTO)
}

/// Resolves a preference (`"auto"` or locale code) into a concrete compiled-in locale code.
pub fn resolve_locale_code(pref: &str) -> &'static str {
    let trimmed = pref.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case(LANG_AUTO) {
        return detect_system_locale_code();
    }
    for loc in SUPPORTED_LOCALES {
        if loc.code.eq_ignore_ascii_case(trimmed) {
            return loc.code;
        }
    }
    detect_system_locale_code()
}

/// Updates the active UI language immediately (no restart required).
pub fn set_language_preference(pref: &str) -> &'static str {
    let norm = normalize_preference(pref);
    let resolved = resolve_locale_code(&norm);
    let mut guard = active_state().write().unwrap_or_else(|e| e.into_inner());
    guard.preference = norm;
    guard.resolved = resolved;
    resolved
}

/// Returns the currently stored preference (`"auto"`, `"en"`, `"ko"`, ...).
pub fn current_preference() -> String {
    active_state()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .preference
        .clone()
}

/// Returns the currently resolved active locale code (`"en"`, `"ko"`, ...).
pub fn current_locale_code() -> &'static str {
    active_state()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .resolved
}

/// Returns a display label for the compact Dashboard language selector button.
pub fn current_selector_label() -> String {
    let pref = current_preference();
    if pref == LANG_AUTO {
        return String::from(t("lang.auto_short"));
    }
    for loc in SUPPORTED_LOCALES {
        if loc.code == pref {
            return String::from(loc.native_name);
        }
    }
    String::from(t("lang.auto_short"))
}

/// Returns the ordered selector options `(preference_value, display_label)` for UI dropdowns:
/// index `0` is `"auto"`, followed by every compiled-in locale in `SUPPORTED_LOCALES`.
pub fn language_menu_options() -> Vec<(&'static str, String)> {
    let mut out = Vec::with_capacity(1 + SUPPORTED_LOCALES.len());
    out.push((LANG_AUTO, String::from(t("lang.auto"))));
    for loc in SUPPORTED_LOCALES {
        out.push((loc.code, String::from(loc.native_name)));
    }
    out
}

/// Looks up `key` in the active locale, automatically falling back to `en` and finally `key` itself.
/// Zero heap allocations (`&'static str` backed by the process-lifetime `OnceLock` catalog).
pub fn t(key: &'static str) -> &'static str {
    t_for(current_locale_code(), key)
}

/// Looks up `key` in an explicit `locale_code`, falling back to `en` and then `key`.
pub fn t_for(locale_code: &str, key: &'static str) -> &'static str {
    if let Some(val) = catalog_for(locale_code).and_then(|m| m.get(key)) {
        return val.as_str();
    }
    if locale_code != FALLBACK_LOCALE {
        if let Some(val) = catalog_for(FALLBACK_LOCALE).and_then(|m| m.get(key)) {
            return val.as_str();
        }
    }
    key
}

/// Formats a localized template string using named `{placeholder}` substitutions so every
/// language can reorder sentence clauses naturally.
pub fn tf(key: &'static str, args: &[(&str, &str)]) -> String {
    let mut out = String::from(t(key));
    for &(name, val) in args {
        let token = format!("{{{name}}}");
        if out.contains(&token) {
            out = out.replace(&token, val);
        }
    }
    out
}

#[cfg(test)]
pub(crate) fn test_ui_locale_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn extract_placeholders(s: &str) -> BTreeSet<String> {
        let mut set = BTreeSet::new();
        let bytes = s.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'{' {
                if let Some(rel_end) = bytes[i + 1..].iter().position(|&b| b == b'}') {
                    let token = &s[i + 1..i + 1 + rel_end];
                    if !token.is_empty() && token.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                        set.insert(token.to_string());
                    }
                    i += rel_end + 2;
                    continue;
                }
            }
            i += 1;
        }
        set
    }

    #[test]
    fn all_locale_catalogs_match_canonical_en_keys_and_placeholders() {
        let en = catalog_for(FALLBACK_LOCALE).expect("canonical en.json must exist");
        assert!(!en.is_empty(), "en.json must not be empty");
        let en_keys: BTreeSet<&String> = en.keys().collect();

        for loc in SUPPORTED_LOCALES {
            let map = catalog_for(loc.code)
                .unwrap_or_else(|| panic!("missing catalog for {}", loc.code));
            let keys: BTreeSet<&String> = map.keys().collect();

            let missing: Vec<&&String> = en_keys.difference(&keys).collect();
            let extra: Vec<&&String> = keys.difference(&en_keys).collect();
            assert!(
                missing.is_empty() && extra.is_empty(),
                "locale '{}' key mismatch: missing={missing:?}, extra={extra:?}",
                loc.code
            );

            for (k, en_val) in en {
                let loc_val = &map[k];
                assert!(
                    !loc_val.trim().is_empty(),
                    "locale '{}' has blank value for key '{k}'",
                    loc.code
                );
                let en_ph = extract_placeholders(en_val);
                let loc_ph = extract_placeholders(loc_val);
                assert_eq!(
                    en_ph, loc_ph,
                    "placeholder mismatch in locale '{}' key '{k}': en={en_ph:?}, {}={loc_ph:?}",
                    loc.code, loc.code
                );
            }
        }
    }

    #[test]
    fn switching_language_and_fallback_work_cleanly() {
        let _guard = test_ui_locale_lock();
        let prev = current_preference();

        assert_eq!(set_language_preference("en"), "en");
        assert_eq!(t("dash.add_drive"), "Add Drive");
        assert_eq!(
            tf("tray.menu.header", &[("count", "3")]),
            "VeloMount (Active mounts: 3)"
        );

        assert_eq!(set_language_preference("ko"), "ko");
        assert_eq!(t("dash.add_drive"), "드라이브 추가");
        assert_eq!(
            tf("tray.menu.header", &[("count", "3")]),
            "VeloMount (활성 마운트: 3개)"
        );

        assert_eq!(set_language_preference("ja"), "ja");
        assert_eq!(t("dash.add_drive"), "ドライブ追加");
        assert_eq!(
            tf("tray.menu.header", &[("count", "3")]),
            "VeloMount（接続中: 3）"
        );

        assert_eq!(set_language_preference("zh-CN"), "zh-CN");
        assert_eq!(t("dash.add_drive"), "添加驱动器");
        assert_eq!(
            tf("tray.menu.header", &[("count", "3")]),
            "VeloMount（已挂载：3 个）"
        );

        assert_eq!(set_language_preference("zh-TW"), "zh-TW");
        assert_eq!(t("dash.add_drive"), "新增磁碟機");
        assert_eq!(
            tf("tray.menu.header", &[("count", "3")]),
            "VeloMount（已掛載：3 個）"
        );

        // Missing key safely falls back to key name without panicking
        assert_eq!(t("nonexistent.demo.key"), "nonexistent.demo.key");

        // Restore previous preference
        set_language_preference(&prev);
    }

    #[test]
    fn win32_lang_id_auto_detection_distinguishes_all_supported_locales() {
        assert_eq!(locale_code_for_win32_lang_id(0x0412), "ko"); // ko-KR
        assert_eq!(locale_code_for_win32_lang_id(0x0411), "ja"); // ja-JP
        assert_eq!(locale_code_for_win32_lang_id(0x0804), "zh-CN"); // zh-CN (PRC)
        assert_eq!(locale_code_for_win32_lang_id(0x1004), "zh-CN"); // zh-SG (Singapore)
        assert_eq!(locale_code_for_win32_lang_id(0x0004), "zh-CN"); // zh-Hans (neutral)
        assert_eq!(locale_code_for_win32_lang_id(0x0404), "zh-TW"); // zh-TW (Taiwan)
        assert_eq!(locale_code_for_win32_lang_id(0x0C04), "zh-TW"); // zh-HK (Hong Kong)
        assert_eq!(locale_code_for_win32_lang_id(0x1404), "zh-TW"); // zh-MO (Macau)
        assert_eq!(locale_code_for_win32_lang_id(0x7C04), "zh-TW"); // zh-Hant (neutral)
        assert_eq!(locale_code_for_win32_lang_id(0x0409), "en"); // en-US
        assert_eq!(locale_code_for_win32_lang_id(0x0407), "en"); // de-DE -> English fallback
    }
}
