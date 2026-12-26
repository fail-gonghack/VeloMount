// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! On-demand manual GitHub Releases update checker (zero background telemetry).
//!
//! Only executes when the user explicitly clicks "Check Updates" in the `About` window.
//! Uses `rustls` + `ring` with strict OS WebPKI root validation (`TlsCertPolicy::SystemRoots`).

use std::time::Duration;

use serde::Deserialize;

use crate::tls::{build_rustls_client_config, TlsCertPolicy};

/// Outcome of a manual GitHub Releases version check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub release_url: String,
    pub update_available: bool,
}

#[derive(Deserialize)]
struct GithubLatestRelease {
    tag_name: String,
    #[serde(default)]
    html_url: String,
}

/// Parses a `vX.Y.Z` or `X.Y.Z` (ignoring optional `-prerelease`/`+build` suffix) into `(major, minor, patch)`.
pub fn parse_semver_core(tag: &str) -> Option<(u64, u64, u64)> {
    let trimmed = tag.trim().trim_start_matches(['v', 'V']);
    let core = trimmed
        .split(['-', '+'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

/// Returns `true` when `latest` represents a strictly newer SemVer version than `current`.
pub fn is_newer_semver(latest: &str, current: &str) -> bool {
    let Some(l) = parse_semver_core(latest) else {
        return false;
    };
    let Some(c) = parse_semver_core(current) else {
        return false;
    };
    if l != c {
        return l > c;
    }
    // Same numeric core: stable release (`0.1.3`) is newer than a prerelease (`0.1.3-rc.1`).
    let l_pre = latest.trim().contains('-');
    let c_pre = current.trim().contains('-');
    !l_pre && c_pre
}

fn parse_github_release_json(
    repo: &str,
    current_version: &str,
    body: &str,
) -> Result<ReleaseCheckResult, String> {
    let parsed: GithubLatestRelease =
        serde_json::from_str(body).map_err(|e| format!("invalid release JSON: {e}"))?;
    let latest_clean = parsed.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
    if parse_semver_core(&latest_clean).is_none() {
        return Err(format!("unrecognized release tag '{}'", parsed.tag_name));
    }
    let fallback_url = format!("https://github.com/{repo}/releases/latest");
    let release_url = if parsed.html_url.starts_with("https://github.com/") {
        parsed.html_url
    } else {
        fallback_url
    };
    let current_clean = current_version.trim().trim_start_matches(['v', 'V']).to_string();
    let update_available = is_newer_semver(&latest_clean, &current_clean);
    Ok(ReleaseCheckResult {
        current_version: current_clean,
        latest_version: latest_clean,
        release_url,
        update_available,
    })
}

/// Queries GitHub's latest release API once for `repo` (e.g. `"fail-gonghack/VeloMount"`).
///
/// Blocking helper intended to run on a short-lived worker thread spawned only on user action.
pub fn check_latest_github_release(
    repo: &str,
    current_version: &str,
) -> Result<ReleaseCheckResult, String> {
    let repo_clean = repo.trim().trim_matches('/');
    let valid_repo = repo_clean.split('/').count() == 2
        && repo_clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'));
    if !valid_repo {
        return Err(String::from("invalid GitHub repository identifier"));
    }

    let (rustls_cfg, _slot) =
        build_rustls_client_config(&TlsCertPolicy::SystemRoots, "api.github.com", 443)
            .map_err(|e| format!("TLS setup failed: {e}"))?;

    let client = reqwest::Client::builder()
        .tls_backend_preconfigured(rustls_cfg)
        .connect_timeout(Duration::from_secs(6))
        .timeout(Duration::from_secs(10))
        .user_agent(format!("VeloMount/{}", current_version.trim()))
        .build()
        .map_err(|e| format!("HTTP client build failed: {e}"))?;

    let api_url = format!("https://api.github.com/repos/{repo_clean}/releases/latest");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime init failed: {e}"))?;

    let body = rt.block_on(async move {
        let resp = client
            .get(&api_url)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("HTTP {}", status.as_u16()));
        }
        resp.text().await.map_err(|e| e.to_string())
    })?;

    parse_github_release_json(repo_clean, current_version, &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_v_prefix_and_prerelease() {
        assert!(is_newer_semver("v0.1.4", "0.1.3"));
        assert!(is_newer_semver("v0.2.0", "0.1.9"));
        assert!(is_newer_semver("1.0.0", "v0.9.9"));
        assert!(is_newer_semver("0.1.3", "0.1.3-rc.1"));
        assert!(!is_newer_semver("v0.1.3", "0.1.3"));
        assert!(!is_newer_semver("0.1.2", "0.1.3"));
        assert!(!is_newer_semver("0.1.3-beta.1", "0.1.3"));
    }

    #[test]
    fn parses_github_release_json_and_validates_url() {
        let json = r#"{
            "tag_name": "v0.2.0",
            "html_url": "https://github.com/fail-gonghack/VeloMount/releases/tag/v0.2.0"
        }"#;
        let res = parse_github_release_json("fail-gonghack/VeloMount", "0.1.3", json).unwrap();
        assert!(res.update_available);
        assert_eq!(res.current_version, "0.1.3");
        assert_eq!(res.latest_version, "0.2.0");
        assert_eq!(
            res.release_url,
            "https://github.com/fail-gonghack/VeloMount/releases/tag/v0.2.0"
        );

        let untrusted = r#"{"tag_name":"v0.1.3","html_url":"https://evil.example/payload"}"#;
        let res2 =
            parse_github_release_json("fail-gonghack/VeloMount", "0.1.3", untrusted).unwrap();
        assert!(!res2.update_available);
        assert_eq!(
            res2.release_url,
            "https://github.com/fail-gonghack/VeloMount/releases/latest"
        );
    }
}
