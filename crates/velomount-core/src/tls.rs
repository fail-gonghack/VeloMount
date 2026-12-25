// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Shared LAN & Cloud TLS certificate verification (`TlsCertPolicy`):
//! - `SystemRoots`: Standard OS native root CA validation (`rustls-native-certs` + `WebPkiServerVerifier`).
//! - `TrustOnFirstUse`: OpenSSH `accept-new` style TOFU for LAN self-signed HTTPS / WebDAVS / FTPS / S3
//!   servers (`192.168.x.x`, NAS, routers, homelab). Tries standard WebPKI first; if self-signed,
//!   persists and pins `SHA256:<base64>` of the leaf X.509 DER certificate on first connection and
//!   strictly blocks if the certificate ever changes on future connections or pooled sessions.
//! - `PinSha256`: Constant-time leaf certificate SHA-256 fingerprint pinning (accepts both
//!   `SHA256:<base64>` and `AA:BB:CC:...` / 64-char hex formats).
//!
//! Deliberately omits any insecure "accept-all" mode, and always verifies cryptographic TLS 1.2 / 1.3
//! handshake signatures via `ring` so passive certificate copies without the private key cannot spoof a peer.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};

use crate::backend::{BackendError, BackendResult};

/// TLS server certificate verification policy.
///
/// Deliberately excludes any blind `accept-all` variant (`AGENTS.md` Hard Constraint #6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum TlsCertPolicy {
    /// Standard WebPKI validation against the operating system's trusted root CA store.
    #[default]
    SystemRoots,
    /// OpenSSH `accept-new` style TOFU: trusts standard WebPKI roots, or for self-signed LAN
    /// certificates pins `SHA256:<base64>` in `path` on first connection and blocks MITM changes.
    TrustOnFirstUse { path: PathBuf },
    /// Pins an explicit leaf certificate SHA-256 fingerprint (`SHA256:<base64>` or 64-hex / `AA:BB:...`).
    PinSha256(String),
}

/// Thread-safe slot recording the leaf certificate SHA-256 fingerprint verified during a session,
/// and enforcing Anti-Split-MITM consistency across all pooled connections/reconnections.
#[derive(Default)]
pub struct TlsPeerFingerprintSlot {
    pinned_digest: Mutex<Option<[u8; 32]>>,
}

impl fmt::Debug for TlsPeerFingerprintSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsPeerFingerprintSlot").finish()
    }
}

impl TlsPeerFingerprintSlot {
    pub fn observed_sha256_string(&self) -> Option<String> {
        self.pinned_digest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .map(|d| format!("SHA256:{}", STANDARD.encode(d)))
    }

    fn enforce_and_record(&self, digest: [u8; 32]) -> Result<(), String> {
        let mut guard = self.pinned_digest.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = *guard {
            if !ct_eq_32(&prev, &digest) {
                return Err(format!(
                    "TLS split-session certificate change blocked (expected SHA256:{}, got SHA256:{})",
                    STANDARD.encode(prev),
                    STANDARD.encode(digest)
                ));
            }
        } else {
            *guard = Some(digest);
        }
        Ok(())
    }
}

/// Computes `[u8; 32]` SHA-256 digest of a DER-encoded X.509 certificate.
pub fn cert_sha256_digest(cert_der: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(cert_der);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

/// Formats a 32-byte SHA-256 digest as `"SHA256:<base64>"`.
pub fn format_sha256_fingerprint(digest: &[u8; 32]) -> String {
    format!("SHA256:{}", STANDARD.encode(digest))
}

/// Parses a user-supplied SHA-256 certificate fingerprint into canonical 32 bytes.
///
/// Accepts:
/// - `"SHA256:<base64>"` or `"sha256:<base64>"` (with or without `'='` padding)
/// - Raw 43/44-char base64 SHA-256
/// - 64-char hex or colon/space-separated hex (`"AA:BB:CC:..."` from Windows/browser cert dialogs)
pub fn parse_sha256_pin_bytes(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let stripped = trimmed
        .strip_prefix("SHA256:")
        .or_else(|| trimmed.strip_prefix("sha256:"))
        .unwrap_or(trimmed)
        .trim();

    // 1. Check hex (`AA:BB:...` or 64 hex chars) when no non-hex base64 chars (`+`, `/`, `=`, `g..z`) appear
    let hex_candidate: String = stripped
        .chars()
        .filter(|&c| c != ':' && c != '-' && !c.is_ascii_whitespace())
        .collect();
    if hex_candidate.len() == 64 && hex_candidate.chars().all(|c| c.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&hex_candidate[i * 2..i * 2 + 2], 16).ok()?;
        }
        return Some(out);
    }

    // 2. Base64 (padded or unpadded)
    let no_pad = stripped.trim_end_matches('=');
    let decoded = STANDARD_NO_PAD
        .decode(no_pad)
        .or_else(|_| STANDARD.decode(stripped))
        .ok()?;
    if decoded.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(&decoded);
        Some(out)
    } else {
        None
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Formats `(host, port)` into canonical lowercase `[host]:port` token for `known_tls_certs`.
pub fn format_tls_endpoint_token(host: &str, port: u16) -> String {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    format!("[{clean}]:{port}")
}

/// Extracts `(host, port, is_https)` from an `http://` or `https://` endpoint URL.
pub fn parse_http_endpoint_host_port(endpoint: &str) -> BackendResult<(String, u16, bool)> {
    let parsed = url::Url::parse(endpoint.trim()).map_err(|_| BackendError::InvalidPath)?;
    let is_https = match parsed.scheme() {
        "https" => true,
        "http" => false,
        _ => return Err(BackendError::InvalidPath),
    };
    let host = parsed
        .host_str()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_string())
        .filter(|h| !h.is_empty())
        .ok_or(BackendError::InvalidPath)?;
    let port = parsed.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 });
    Ok((host, port, is_https))
}

fn cached_system_root_store() -> &'static Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS.get_or_init(|| {
        let mut store = RootCertStore::empty();
        let loaded = rustls_native_certs::load_native_certs();
        for cert in loaded.certs {
            let _ = store.add(cert);
        }
        Arc::new(store)
    })
}

fn ring_crypto_provider() -> Arc<CryptoProvider> {
    #[allow(deprecated)]
    let p = rustls::crypto::ring::default_provider();
    Arc::new(p)
}

#[derive(Debug)]
struct LanTlsServerVerifier {
    host: String,
    port: u16,
    policy: TlsCertPolicy,
    webpki: Option<Arc<WebPkiServerVerifier>>,
    provider: Arc<CryptoProvider>,
    peer_slot: Arc<TlsPeerFingerprintSlot>,
}

impl LanTlsServerVerifier {
    fn verify_against_policy(&self, leaf_der: &[u8]) -> Result<(), String> {
        let actual = cert_sha256_digest(leaf_der);
        match &self.policy {
            TlsCertPolicy::SystemRoots => Err(String::from("certificate not trusted by system roots")),
            TlsCertPolicy::PinSha256(pin_str) => {
                let Some(expected) = parse_sha256_pin_bytes(pin_str) else {
                    return Err(String::from("invalid SHA-256 certificate pin format"));
                };
                if ct_eq_32(&actual, &expected) {
                    self.peer_slot.enforce_and_record(actual)
                } else {
                    Err(format!(
                        "TLS certificate SHA-256 pin mismatch for {}:{} (got {})",
                        self.host,
                        self.port,
                        format_sha256_fingerprint(&actual)
                    ))
                }
            }
            TlsCertPolicy::TrustOnFirstUse { path } => {
                check_or_record_tofu_tls_cert(path, &self.host, self.port, &actual)?;
                self.peer_slot.enforce_and_record(actual)
            }
        }
    }
}

impl ServerCertVerifier for LanTlsServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        // For SystemRoots and TrustOnFirstUse, try standard WebPKI validation first
        if !matches!(self.policy, TlsCertPolicy::PinSha256(_)) {
            if let Some(ref wp) = self.webpki {
                if wp
                    .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                    .is_ok()
                {
                    let digest = cert_sha256_digest(end_entity.as_ref());
                    self.peer_slot
                        .enforce_and_record(digest)
                        .map_err(|_| TlsError::InvalidCertificate(CertificateError::ApplicationVerificationFailure))?;
                    return Ok(ServerCertVerified::assertion());
                }
            }
            if matches!(self.policy, TlsCertPolicy::SystemRoots) {
                return Err(TlsError::InvalidCertificate(
                    CertificateError::UnknownIssuer,
                ));
            }
        }

        self.verify_against_policy(end_entity.as_ref())
            .map(|()| ServerCertVerified::assertion())
            .map_err(|reason| {
                eprintln!("[velomount-tls] rejected server certificate: {reason}");
                TlsError::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
            })
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn check_or_record_tofu_tls_cert(
    path: &Path,
    host: &str,
    port: u16,
    actual: &[u8; 32],
) -> Result<(), String> {
    static FILE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    let _guard = FILE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let token = format_tls_endpoint_token(host, port);
    if path.exists() {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("failed reading TLS TOFU store '{}': {e}", path.display()))?;
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(host_tok) = parts.next() else {
                continue;
            };
            let Some(fp_tok) = parts.next() else {
                continue;
            };
            if host_tok.eq_ignore_ascii_case(&token) {
                let Some(stored) = parse_sha256_pin_bytes(fp_tok) else {
                    return Err(format!(
                        "corrupt SHA-256 entry for {token} in '{}'",
                        path.display()
                    ));
                };
                if ct_eq_32(&stored, actual) {
                    return Ok(());
                } else {
                    return Err(format!(
                        "REMOTE TLS CERTIFICATE HAS CHANGED for {token} (expected {}, got {} — potential MITM)",
                        format_sha256_fingerprint(&stored),
                        format_sha256_fingerprint(actual)
                    ));
                }
            }
        }
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed creating TLS TOFU directory '{}': {e}",
                    parent.display()
                )
            })?;
        }
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("failed opening TLS TOFU store '{}': {e}", path.display()))?;
    writeln!(f, "{token} {}", format_sha256_fingerprint(actual))
        .map_err(|e| format!("failed writing TLS TOFU store '{}': {e}", path.display()))?;
    Ok(())
}

/// Builds a `rustls::ClientConfig` backed by `ring` enforcing `policy` for `(host, port)`,
/// returning `(ClientConfig, Arc<TlsPeerFingerprintSlot>)`.
pub fn build_rustls_client_config(
    policy: &TlsCertPolicy,
    host: &str,
    port: u16,
) -> BackendResult<(ClientConfig, Arc<TlsPeerFingerprintSlot>)> {
    if let TlsCertPolicy::PinSha256(ref pin) = policy {
        if parse_sha256_pin_bytes(pin).is_none() {
            return Err(BackendError::PermissionDenied);
        }
    }

    let provider = ring_crypto_provider();
    let roots = cached_system_root_store().clone();
    let webpki = if roots.is_empty() {
        None
    } else {
        WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
            .build()
            .ok()
    };

    let peer_slot = Arc::new(TlsPeerFingerprintSlot::default());
    let verifier = Arc::new(LanTlsServerVerifier {
        host: host.trim().to_string(),
        port,
        policy: policy.clone(),
        webpki,
        provider: provider.clone(),
        peer_slot: peer_slot.clone(),
    });

    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| BackendError::Io(format!("rustls protocol version init failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    Ok((cfg, peer_slot))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_base64_and_hex_sha256_fingerprints_and_enforces_tofu() {
        let cert_a = b"dummy-self-signed-der-cert-alpha";
        let cert_b = b"dummy-self-signed-der-cert-bravo";
        let dig_a = cert_sha256_digest(cert_a);

        // 1. Base64 (`SHA256:...` and unpadded)
        let b64_fp = format_sha256_fingerprint(&dig_a);
        assert_eq!(parse_sha256_pin_bytes(&b64_fp), Some(dig_a));
        assert_eq!(
            parse_sha256_pin_bytes(b64_fp.trim_end_matches('=')),
            Some(dig_a)
        );

        // 2. Browser / Windows colon-separated hex (`AA:BB:...`)
        let hex_colon: String = dig_a
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(parse_sha256_pin_bytes(&hex_colon), Some(dig_a));

        // 3. TOFU first connect records, second connect succeeds, changed cert is blocked!
        let tmp = std::env::temp_dir().join(format!(
            "velomount_tls_tofu_test_{}.txt",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);

        let dig_b = cert_sha256_digest(cert_b);
        check_or_record_tofu_tls_cert(&tmp, "192.168.0.11", 8443, &dig_a)
            .expect("first TOFU connection must record pin");
        check_or_record_tofu_tls_cert(&tmp, "192.168.0.11", 8443, &dig_a)
            .expect("second TOFU connection with same cert must pass");
        let mitm = check_or_record_tofu_tls_cert(&tmp, "192.168.0.11", 8443, &dig_b);
        assert!(mitm.is_err(), "changed TLS cert must be blocked as MITM");

        let _ = fs::remove_file(&tmp);
    }
}
