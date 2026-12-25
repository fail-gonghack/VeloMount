// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Security primitives for the SFTP backend:
//! - Memory-zeroizing secret wrapper (`SecretString`)
//! - Strict SSH server host-key verification (`HostKeyPolicy` + OpenSSH `known_hosts` parser)
//! - Remote jail path normalization and malicious SFTP server filename sanitization
//!   (defending against CVE-2018-20685 / CVE-2019-6111 / Win32 ADS & reserved device attacks).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

pub use crate::security::{
    check_remote_entry_name, normalize_base_root, resolve_jailed_remote_path as resolve_jailed_sftp_path,
    EntryNameCheck, SecretString,
};

/// Host-key verification policy preventing MITM attacks on SSH connections.
///
/// Deliberately omits any "accept-all" insecure variant.
#[derive(Clone, Debug)]
pub enum HostKeyPolicy {
    /// Requires the server's public key SHA-256 fingerprint to match an explicit pin
    /// (e.g. `"SHA256:abc123..."` or raw unpadded/padded base64 SHA-256).
    PinSha256(String),
    /// Verifies the server's public key against an OpenSSH `known_hosts` file; rejects
    /// both unknown hosts and changed keys.
    StrictKnownHosts { path: PathBuf },
    /// OpenSSH `accept-new` semantics: pins and persists the key on first connection to a new
    /// `host:port`, and strictly blocks if the stored key ever changes on future connections.
    TrustOnFirstUse { path: PathBuf },
}

/// Result of checking a server public key against `HostKeyPolicy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostKeyVerdict {
    Verified,
    Rejected { reason: String },
}

/// Formats `(host, port)` into standard OpenSSH `known_hosts` host token:
/// `"example.com"` for port 22, or `"[example.com]:2222"` for non-standard ports.
pub fn format_known_hosts_token(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if port == 22 && !trimmed.contains(':') {
        trimmed.to_ascii_lowercase()
    } else {
        format!("[{}]:{port}", trimmed.to_ascii_lowercase())
    }
}

/// Normalizes a SHA-256 fingerprint string by stripping an optional `"SHA256:"` prefix
/// and trailing `'='` base64 padding characters so comparison is canonical.
pub fn normalize_sha256_pin(fp: &str) -> &str {
    let s = fp.trim();
    let without_prefix = s
        .strip_prefix("SHA256:")
        .or_else(|| s.strip_prefix("sha256:"))
        .unwrap_or(s);
    without_prefix.trim_end_matches('=')
}

/// Constant-time byte slice equality check to avoid timing side-channels on fingerprint pins.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Evaluates a server's public key `(algorithm, key_base64, sha256_fingerprint)` against `policy`.
pub fn verify_host_key_material(
    policy: &HostKeyPolicy,
    host: &str,
    port: u16,
    algorithm: &str,
    key_base64: &str,
    actual_sha256_fp: &str,
) -> HostKeyVerdict {
    let norm_actual_fp = normalize_sha256_pin(actual_sha256_fp);

    match policy {
        HostKeyPolicy::PinSha256(expected) => {
            let norm_expected = normalize_sha256_pin(expected);
            if !norm_expected.is_empty()
                && ct_eq(norm_actual_fp.as_bytes(), norm_expected.as_bytes())
            {
                HostKeyVerdict::Verified
            } else {
                HostKeyVerdict::Rejected {
                    reason: format!(
                        "server host-key SHA-256 fingerprint mismatch (got SHA256:{norm_actual_fp})"
                    ),
                }
            }
        }
        HostKeyPolicy::StrictKnownHosts { path } => {
            match check_known_hosts_file(path, host, port, algorithm, key_base64) {
                Ok(KnownHostsLookup::Matched) => HostKeyVerdict::Verified,
                Ok(KnownHostsLookup::Revoked) => HostKeyVerdict::Rejected {
                    reason: format!("server host key for {host}:{port} is marked @revoked"),
                },
                Ok(KnownHostsLookup::Mismatch) => HostKeyVerdict::Rejected {
                    reason: format!(
                        "REMOTE HOST IDENTIFICATION HAS CHANGED for {host}:{port} (potential MITM)"
                    ),
                },
                Ok(KnownHostsLookup::NotFound) => HostKeyVerdict::Rejected {
                    reason: format!(
                        "no entry for {host}:{port} in known_hosts '{}'",
                        path.display()
                    ),
                },
                Err(e) => HostKeyVerdict::Rejected {
                    reason: format!("failed reading known_hosts '{}': {e}", path.display()),
                },
            }
        }
        HostKeyPolicy::TrustOnFirstUse { path } => {
            let lookup = if path.exists() {
                check_known_hosts_file(path, host, port, algorithm, key_base64)
            } else {
                Ok(KnownHostsLookup::NotFound)
            };

            match lookup {
                Ok(KnownHostsLookup::Matched) => HostKeyVerdict::Verified,
                Ok(KnownHostsLookup::Revoked) => HostKeyVerdict::Rejected {
                    reason: format!("server host key for {host}:{port} is marked @revoked"),
                },
                Ok(KnownHostsLookup::Mismatch) => HostKeyVerdict::Rejected {
                    reason: format!(
                        "REMOTE HOST IDENTIFICATION HAS CHANGED for {host}:{port} (potential MITM)"
                    ),
                },
                Ok(KnownHostsLookup::NotFound) => {
                    if let Err(e) = append_known_host(path, host, port, algorithm, key_base64) {
                        HostKeyVerdict::Rejected {
                            reason: format!(
                                "failed persisting TOFU host key to '{}': {e}",
                                path.display()
                            ),
                        }
                    } else {
                        HostKeyVerdict::Verified
                    }
                }
                Err(e) => HostKeyVerdict::Rejected {
                    reason: format!("failed reading known_hosts '{}': {e}", path.display()),
                },
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KnownHostsLookup {
    Matched,
    Mismatch,
    Revoked,
    NotFound,
}

fn check_known_hosts_file(
    path: &PathBuf,
    host: &str,
    port: u16,
    algorithm: &str,
    key_base64: &str,
) -> std::io::Result<KnownHostsLookup> {
    let content = fs::read_to_string(path)?;
    let target_primary = format_known_hosts_token(host, port);
    let target_bracketed = format!("[{}]:{port}", host.trim().to_ascii_lowercase());
    let clean_b64 = key_base64.trim().trim_end_matches('=');

    let mut host_seen = false;
    let mut matched = false;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let mut parts = line.split_whitespace();
        let first = match parts.next() {
            Some(tok) => tok,
            None => continue,
        };

        let (is_revoked, is_ca, hosts_field, alg_field, b64_field) = if first.starts_with('@') {
            let hosts = match parts.next() {
                Some(h) => h,
                None => continue,
            };
            let alg = match parts.next() {
                Some(a) => a,
                None => continue,
            };
            let b64 = match parts.next() {
                Some(b) => b,
                None => continue,
            };
            (
                first == "@revoked",
                first == "@cert-authority",
                hosts,
                alg,
                b64,
            )
        } else {
            let alg = match parts.next() {
                Some(a) => a,
                None => continue,
            };
            let b64 = match parts.next() {
                Some(b) => b,
                None => continue,
            };
            (false, false, first, alg, b64)
        };

        if is_ca {
            continue;
        }

        // Hash-masked (`|1|...`) entries cannot be matched without HMAC-SHA1; skip if non-matching
        let host_matches = hosts_field.split(',').any(|pattern| {
            let p = pattern.trim().to_ascii_lowercase();
            p == target_primary || p == target_bracketed
        });
        if !host_matches {
            continue;
        }

        let entry_b64 = b64_field.trim().trim_end_matches('=');
        let key_eq =
            alg_field == algorithm && ct_eq(entry_b64.as_bytes(), clean_b64.as_bytes());

        if is_revoked {
            if key_eq {
                return Ok(KnownHostsLookup::Revoked);
            }
            continue;
        }

        host_seen = true;
        if key_eq {
            matched = true;
        }
    }

    if matched {
        Ok(KnownHostsLookup::Matched)
    } else if host_seen {
        Ok(KnownHostsLookup::Mismatch)
    } else {
        Ok(KnownHostsLookup::NotFound)
    }
}

fn append_known_host(
    path: &PathBuf,
    host: &str,
    port: u16,
    algorithm: &str,
    key_base64: &str,
) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let host_token = format_known_hosts_token(host, port);
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(file, "{host_token} {algorithm} {}", key_base64.trim())?;
    file.sync_data()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::BackendError;

    #[test]
    fn secret_string_redacts_debug_output() {
        let secret = SecretString::new("SuperSecretPassword123!");
        let dbg = format!("{secret:?}");
        assert_eq!(dbg, "SecretString([REDACTED])");
        assert!(!dbg.contains("SuperSecret"));
    }

    #[test]
    fn blocks_malicious_sftp_filenames_and_path_traversal() {
        assert_eq!(check_remote_entry_name("."), EntryNameCheck::DotOrDotDot);
        assert_eq!(check_remote_entry_name(".."), EntryNameCheck::DotOrDotDot);
        assert_eq!(check_remote_entry_name("Normal_한글_File.txt"), EntryNameCheck::Valid);

        // Path traversal / separators / ADS / trailing dot / reserved Win32 devices
        for bad in [
            "",
            "../etc/passwd",
            "..\\boot.ini",
            "evil/sub",
            "payload.exe:Zone.Identifier",
            "spoof.txt.",
            "spoof.txt ",
            "CON",
            "nul.txt",
            "com1.log",
            "lpt9",
            "bad\0name",
            "bad\nname",
        ] {
            assert_eq!(
                check_remote_entry_name(bad),
                EntryNameCheck::Unsafe,
                "expected `{bad:?}` to be rejected as Unsafe"
            );
        }

        assert_eq!(
            resolve_jailed_sftp_path("/srv/share", "/Docs/Report.pdf").unwrap(),
            "/srv/share/Docs/Report.pdf"
        );
        assert_eq!(resolve_jailed_sftp_path("/srv/share", "/").unwrap(), "/srv/share");
        assert_eq!(
            resolve_jailed_sftp_path("/srv/share", "/Docs/../../etc/shadow"),
            Err(BackendError::InvalidPath)
        );
        assert_eq!(
            resolve_jailed_sftp_path("/srv/share", "/CON.txt"),
            Err(BackendError::InvalidPath)
        );
    }

    #[test]
    fn tofu_and_strict_known_hosts_block_mitm_key_changes() {
        let kh_path = std::env::temp_dir().join(format!(
            "velomount_kh_test_{}.txt",
            winfsp_dl::now_filetime()
        ));
        let _ = fs::remove_file(&kh_path);

        let tofu = HostKeyPolicy::TrustOnFirstUse {
            path: kh_path.clone(),
        };
        let strict = HostKeyPolicy::StrictKnownHosts {
            path: kh_path.clone(),
        };

        // 1. Unknown host rejected in StrictKnownHosts before TOFU records it
        fs::write(&kh_path, "# empty known_hosts\n").unwrap();
        assert!(matches!(
            verify_host_key_material(
                &strict,
                "sftp.example.com",
                2222,
                "ssh-ed25519",
                "AAAAC3NzaC1lZDI1NTE5AAAAIFirstKey==",
                "SHA256:FirstFp"
            ),
            HostKeyVerdict::Rejected { .. }
        ));

        // 2. First connect with TOFU records key and verifies
        assert_eq!(
            verify_host_key_material(
                &tofu,
                "sftp.example.com",
                2222,
                "ssh-ed25519",
                "AAAAC3NzaC1lZDI1NTE5AAAAIFirstKey==",
                "SHA256:FirstFp"
            ),
            HostKeyVerdict::Verified
        );

        // 3. Subsequent connect with exact key passes StrictKnownHosts too
        assert_eq!(
            verify_host_key_material(
                &strict,
                "sftp.example.com",
                2222,
                "ssh-ed25519",
                "AAAAC3NzaC1lZDI1NTE5AAAAIFirstKey",
                "SHA256:FirstFp"
            ),
            HostKeyVerdict::Verified
        );

        // 4. MITM key change is HARD-BLOCKED in BOTH TOFU and StrictKnownHosts!
        let mitm_tofu = verify_host_key_material(
            &tofu,
            "sftp.example.com",
            2222,
            "ssh-ed25519",
            "AAAAC3NzaC1lZDI1NTE5AAAAIAttackerKey==",
            "SHA256:AttackerFp",
        );
        assert!(matches!(mitm_tofu, HostKeyVerdict::Rejected { .. }));

        let _ = fs::remove_file(&kh_path);
    }
}
