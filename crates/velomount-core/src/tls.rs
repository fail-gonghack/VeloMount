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
use std::net::IpAddr;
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
pub use crate::backend::{TlsCertRejection, TlsRejectKind};

const WEBPKI_MARKER_TOKEN: &str = "WEBPKI";

/// TLS server certificate verification policy.
///
/// Deliberately excludes any blind `accept-all` variant (`AGENTS.md` Hard Constraint #6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum TlsCertPolicy {
    /// Standard WebPKI validation against the operating system's trusted root CA store.
    #[default]
    SystemRoots,
    /// Interactive TOFU (recommended default for desktop GUI):
    /// 1. Accepts valid OS WebPKI certificates and records a `WEBPKI` downgrade-protection marker.
    /// 2. Accepts certificates explicitly pinned in `path` (e.g. previously approved LAN NAS).
    /// 3. Rejects unpinned self-signed certificates (`UntrustedNew`), WebPKI downgrades
    ///    (`WebPkiDowngrade`), and changed pins (`FingerprintChanged`) **prior to sending any
    ///    credentials**, returning structured fingerprint details so the UI can prompt the user.
    InteractiveTofu { path: PathBuf },
    /// Non-interactive OpenSSH `accept-new` style TOFU (for CLI/automated LAN testbeds):
    /// trusts standard WebPKI roots (recording `WEBPKI` to block downgrade MITM), or for new
    /// self-signed certificates pins `SHA256:<base64>` in `path` on first connect and blocks changes.
    TrustOnFirstUse { path: PathBuf },
    /// Pins an explicit leaf certificate SHA-256 fingerprint (`SHA256:<base64>` or 64-hex / `AA:BB:...`).
    PinSha256(String),
}

/// Thread-safe slot recording the leaf certificate SHA-256 fingerprint verified during a session,
/// enforcing Anti-Split-MITM consistency across pooled connections, and capturing structured
/// rejection info when certificate validation fails prior to credential transmission.
#[derive(Default)]
pub struct TlsPeerFingerprintSlot {
    pinned_digest: Mutex<Option<[u8; 32]>>,
    last_rejection: Mutex<Option<TlsCertRejection>>,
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

    /// Returns and clears the most recent structured certificate rejection captured on this slot.
    pub fn take_rejection(&self) -> Option<TlsCertRejection> {
        self.last_rejection
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    /// Returns a clone of the most recent structured certificate rejection, if any.
    pub fn last_rejection(&self) -> Option<TlsCertRejection> {
        self.last_rejection
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn record_rejection(&self, rej: TlsCertRejection) {
        *self
            .last_rejection
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(rej);
    }

    fn clear_rejection(&self) {
        *self
            .last_rejection
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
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

/// Returns `true` when `host` refers to a private RFC 1918 / RFC 6598 / loopback / link-local /
/// ULA IP address or local network hostname (`localhost`, `.local`, `.lan`, single-label NAS name).
pub fn is_private_or_local_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() {
        return false;
    }

    if let Ok(ip) = clean.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || (o[0] == 100 && (o[1] & 0xC0) == 64) // RFC 6598 CGNAT / Tailscale 100.64.0.0/10
            }
            IpAddr::V6(v6) => {
                if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                    let o = mapped_v4.octets();
                    return mapped_v4.is_private()
                        || mapped_v4.is_loopback()
                        || mapped_v4.is_link_local()
                        || (o[0] == 100 && (o[1] & 0xC0) == 64);
                }
                let s = v6.segments();
                v6.is_loopback()
                    || (s[0] & 0xFE00) == 0xFC00 // fc00::/7 Unique Local
                    || (s[0] & 0xFFC0) == 0xFE80 // fe80::/10 Link-Local
            }
        };
    }

    clean == "localhost"
        || !clean.contains('.')
        || clean.ends_with(".local")
        || clean.ends_with(".lan")
        || clean.ends_with(".home")
        || clean.ends_with(".home.arpa")
        || clean.ends_with(".localdomain")
        || clean.ends_with(".internal")
        || clean.ends_with(".intranet")
        || clean.ends_with(".corp")
}

/// Formats a `"SHA256:<base64>"` (or hex) fingerprint into readable uppercase colon-separated hex
/// (`"AA:BB:CC:..."`) for user verification dialogs.
pub fn format_sha256_colon_hex(sha256_fp: &str) -> Option<String> {
    let bytes = parse_sha256_pin_bytes(sha256_fp)?;
    let mut out = String::with_capacity(32 * 3 - 1);
    for (idx, b) in bytes.iter().enumerate() {
        if idx > 0 {
            out.push(':');
        }
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02X}");
    }
    Some(out)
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
    fn make_rejection(&self, actual: &[u8; 32], kind: TlsRejectKind) -> TlsCertRejection {
        TlsCertRejection {
            host: self.host.clone(),
            port: self.port,
            actual_sha256: format_sha256_fingerprint(actual),
            is_private_network: is_private_or_local_host(&self.host),
            kind,
        }
    }

    fn verify_against_policy(&self, leaf_der: &[u8], webpki_expired: bool) -> Result<(), String> {
        let actual = cert_sha256_digest(leaf_der);
        match &self.policy {
            TlsCertPolicy::SystemRoots => {
                self.peer_slot
                    .record_rejection(self.make_rejection(&actual, TlsRejectKind::SystemRootsRejected));
                Err(String::from("certificate not trusted by system roots"))
            }
            TlsCertPolicy::PinSha256(pin_str) => {
                let Some(expected) = parse_sha256_pin_bytes(pin_str) else {
                    self.peer_slot.record_rejection(self.make_rejection(
                        &actual,
                        TlsRejectKind::PinMismatch {
                            expected_sha256: pin_str.clone(),
                        },
                    ));
                    return Err(String::from("invalid SHA-256 certificate pin format"));
                };
                if ct_eq_32(&actual, &expected) {
                    self.peer_slot.clear_rejection();
                    self.peer_slot.enforce_and_record(actual)
                } else {
                    let expected_str = format_sha256_fingerprint(&expected);
                    self.peer_slot.record_rejection(self.make_rejection(
                        &actual,
                        TlsRejectKind::PinMismatch {
                            expected_sha256: expected_str,
                        },
                    ));
                    Err(format!(
                        "TLS certificate SHA-256 pin mismatch for {}:{} (got {})",
                        self.host,
                        self.port,
                        format_sha256_fingerprint(&actual)
                    ))
                }
            }
            TlsCertPolicy::InteractiveTofu { path } => {
                match check_known_tls_cert_store(
                    path,
                    &self.host,
                    self.port,
                    &actual,
                    false,
                    webpki_expired,
                ) {
                    Ok(()) => {
                        self.peer_slot.clear_rejection();
                        self.peer_slot.enforce_and_record(actual)
                    }
                    Err((kind, reason)) => {
                        self.peer_slot
                            .record_rejection(self.make_rejection(&actual, kind));
                        Err(reason)
                    }
                }
            }
            TlsCertPolicy::TrustOnFirstUse { path } => {
                match check_known_tls_cert_store(
                    path,
                    &self.host,
                    self.port,
                    &actual,
                    true,
                    webpki_expired,
                ) {
                    Ok(()) => {
                        self.peer_slot.clear_rejection();
                        self.peer_slot.enforce_and_record(actual)
                    }
                    Err((kind, reason)) => {
                        self.peer_slot
                            .record_rejection(self.make_rejection(&actual, kind));
                        Err(reason)
                    }
                }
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
        // For SystemRoots, InteractiveTofu, and TrustOnFirstUse, try standard WebPKI validation first
        let mut webpki_expired = false;
        if !matches!(self.policy, TlsCertPolicy::PinSha256(_)) {
            if let Some(ref wp) = self.webpki {
                match wp.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now) {
                    Ok(_) => {
                        let digest = cert_sha256_digest(end_entity.as_ref());
                        self.peer_slot.clear_rejection();
                        self.peer_slot
                            .enforce_and_record(digest)
                            .map_err(|_| TlsError::InvalidCertificate(CertificateError::ApplicationVerificationFailure))?;
                        if let TlsCertPolicy::InteractiveTofu { path }
                        | TlsCertPolicy::TrustOnFirstUse { path } = &self.policy
                        {
                            let _ = record_webpki_marker_with_digest(
                                path,
                                &self.host,
                                self.port,
                                &digest,
                            );
                        }
                        return Ok(ServerCertVerified::assertion());
                    }
                    Err(TlsError::InvalidCertificate(CertificateError::Expired)) => {
                        webpki_expired = true;
                    }
                    Err(_) => {}
                }
            }
            if matches!(self.policy, TlsCertPolicy::SystemRoots) {
                let actual = cert_sha256_digest(end_entity.as_ref());
                self.peer_slot
                    .record_rejection(self.make_rejection(&actual, TlsRejectKind::SystemRootsRejected));
                return Err(TlsError::InvalidCertificate(
                    CertificateError::UnknownIssuer,
                ));
            }
        }

        self.verify_against_policy(end_entity.as_ref(), webpki_expired)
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

fn tls_store_file_lock() -> &'static Mutex<()> {
    static FILE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    FILE_LOCK.get_or_init(|| Mutex::new(()))
}

#[derive(Debug, PartialEq, Eq)]
enum StoredTlsEntry {
    WebPkiOnly { last_digest: Option<[u8; 32]> },
    Pinned([u8; 32]),
    Corrupt,
}

fn lookup_tls_store_entry_locked(path: &Path, token: &str) -> Result<Option<StoredTlsEntry>, String> {
    if !path.exists() {
        return Ok(None);
    }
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
        if host_tok.eq_ignore_ascii_case(token) {
            if fp_tok.eq_ignore_ascii_case(WEBPKI_MARKER_TOKEN) {
                let last_digest = parts.next().and_then(parse_sha256_pin_bytes);
                return Ok(Some(StoredTlsEntry::WebPkiOnly { last_digest }));
            }
            return match parse_sha256_pin_bytes(fp_tok) {
                Some(stored) => Ok(Some(StoredTlsEntry::Pinned(stored))),
                None => Ok(Some(StoredTlsEntry::Corrupt)),
            };
        }
    }
    Ok(None)
}

fn check_known_tls_cert_store(
    path: &Path,
    host: &str,
    port: u16,
    actual: &[u8; 32],
    auto_record_new: bool,
    webpki_expired: bool,
) -> Result<(), (TlsRejectKind, String)> {
    let _guard = tls_store_file_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let token = format_tls_endpoint_token(host, port);

    match lookup_tls_store_entry_locked(path, &token)
        .map_err(|e| (TlsRejectKind::SystemRootsRejected, e))?
    {
        Some(StoredTlsEntry::WebPkiOnly { last_digest }) => {
            if webpki_expired && last_digest.is_some_and(|d| ct_eq_32(&d, actual)) {
                return Err((
                    TlsRejectKind::WebPkiCertExpired,
                    format!(
                        "TLS certificate EXPIRED for {token}: same certificate previously verified by public CA ({}) has expired",
                        format_sha256_fingerprint(actual)
                    ),
                ));
            }
            return Err((
                TlsRejectKind::WebPkiDowngrade,
                format!(
                    "REMOTE TLS DOWNGRADE BLOCKED for {token}: previously verified by public CA, got untrusted {}",
                    format_sha256_fingerprint(actual)
                ),
            ));
        }
        Some(StoredTlsEntry::Pinned(stored)) => {
            if ct_eq_32(&stored, actual) {
                return Ok(());
            }
            let expected_str = format_sha256_fingerprint(&stored);
            return Err((
                TlsRejectKind::FingerprintChanged {
                    expected_sha256: expected_str.clone(),
                },
                format!(
                    "REMOTE TLS CERTIFICATE HAS CHANGED for {token} (expected {expected_str}, got {} — potential MITM)",
                    format_sha256_fingerprint(actual)
                ),
            ));
        }
        Some(StoredTlsEntry::Corrupt) => {
            return Err((
                TlsRejectKind::SystemRootsRejected,
                format!("corrupt SHA-256 entry for {token} in '{}'", path.display()),
            ));
        }
        None => {}
    }

    if !auto_record_new {
        return Err((
            TlsRejectKind::UntrustedNew,
            format!(
                "untrusted TLS certificate for {token} ({}) requires explicit user confirmation",
                format_sha256_fingerprint(actual)
            ),
        ));
    }

    append_tls_store_line_locked(path, &token, &format_sha256_fingerprint(actual))
        .map_err(|e| (TlsRejectKind::SystemRootsRejected, e))
}

fn append_tls_store_line_locked(path: &Path, token: &str, value: &str) -> Result<(), String> {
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
    writeln!(f, "{token} {value}")
        .map_err(|e| format!("failed writing TLS TOFU store '{}': {e}", path.display()))?;
    Ok(())
}

fn rewrite_tls_store_entry_locked(
    path: &Path,
    token: &str,
    replacement_value: Option<&str>,
) -> Result<bool, String> {
    let mut kept_lines: Vec<String> = Vec::new();
    let mut removed_any = false;
    if path.exists() {
        let content = fs::read_to_string(path)
            .map_err(|e| format!("failed reading TLS TOFU store '{}': {e}", path.display()))?;
        for raw_line in content.lines() {
            let trimmed = raw_line.trim();
            let same_host = !trimmed.is_empty()
                && !trimmed.starts_with('#')
                && trimmed
                    .split_whitespace()
                    .next()
                    .is_some_and(|h| h.eq_ignore_ascii_case(token));
            if same_host {
                removed_any = true;
            } else {
                kept_lines.push(raw_line.to_string());
            }
        }
    }
    if let Some(val) = replacement_value {
        kept_lines.push(format!("{token} {val}"));
    } else if !removed_any {
        return Ok(false);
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

    let mut body = kept_lines.join("\n");
    if !body.is_empty() {
        body.push('\n');
    }

    let tmp_path = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp_path, body.as_bytes())
        .map_err(|e| format!("failed writing temp TLS TOFU store '{}': {e}", tmp_path.display()))?;
    if fs::rename(&tmp_path, path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        fs::write(path, body.as_bytes())
            .map_err(|e| format!("failed updating TLS TOFU store '{}': {e}", path.display()))?;
    }
    Ok(removed_any)
}

/// Records `[host]:port WEBPKI` in `path` if no entry exists yet for `(host, port)`,
/// preventing future silent or interactive downgrades from a public CA certificate to a
/// self-signed MITM certificate on untrusted networks.
pub fn record_webpki_marker_if_absent(path: &Path, host: &str, port: u16) -> Result<(), String> {
    let _guard = tls_store_file_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let token = format_tls_endpoint_token(host, port);
    if lookup_tls_store_entry_locked(path, &token)?.is_some() {
        return Ok(());
    }
    append_tls_store_line_locked(path, &token, WEBPKI_MARKER_TOKEN)
}

/// Records `[host]:port WEBPKI SHA256:<digest>` when no entry exists yet, or refreshes the last
/// verified public leaf digest on an existing `WEBPKI` marker (e.g. after normal Let's Encrypt
/// renewal) so expired-cert errors can be cleanly distinguished from MITM certificate swaps.
pub fn record_webpki_marker_with_digest(
    path: &Path,
    host: &str,
    port: u16,
    digest: &[u8; 32],
) -> Result<(), String> {
    let _guard = tls_store_file_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let token = format_tls_endpoint_token(host, port);
    let val = format!("{WEBPKI_MARKER_TOKEN} {}", format_sha256_fingerprint(digest));
    match lookup_tls_store_entry_locked(path, &token)? {
        None => append_tls_store_line_locked(path, &token, &val),
        Some(StoredTlsEntry::WebPkiOnly { last_digest }) => {
            if last_digest.is_some_and(|d| ct_eq_32(&d, digest)) {
                return Ok(());
            }
            let _ = rewrite_tls_store_entry_locked(path, &token, Some(&val))?;
            Ok(())
        }
        Some(StoredTlsEntry::Pinned(_)) | Some(StoredTlsEntry::Corrupt) => Ok(()),
    }
}

/// Returns `true` if `path` currently holds a saved TLS trust entry (`WEBPKI` or pinned SHA-256)
/// for `(host, port)`.
pub fn has_known_tls_entry(path: &Path, host: &str, port: u16) -> bool {
    let _guard = tls_store_file_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let token = format_tls_endpoint_token(host, port);
    matches!(lookup_tls_store_entry_locked(path, &token), Ok(Some(_)))
}

/// Atomically removes any saved TLS trust record (`WEBPKI` marker or pinned SHA-256) for
/// `(host, port)` from `path`. Returns `Ok(true)` if an entry was removed, `Ok(false)` if none
/// existed.
pub fn remove_known_tls_entry(path: &Path, host: &str, port: u16) -> Result<bool, String> {
    let _guard = tls_store_file_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let token = format_tls_endpoint_token(host, port);
    rewrite_tls_store_entry_locked(path, &token, None)
}

/// Atomically upserts an explicitly user-approved leaf certificate SHA-256 fingerprint for
/// `(host, port)` in `path`, replacing any prior pin or marker for the same endpoint.
pub fn record_trusted_tls_fingerprint(
    path: &Path,
    host: &str,
    port: u16,
    sha256_fp: &str,
) -> Result<(), String> {
    let digest = parse_sha256_pin_bytes(sha256_fp)
        .ok_or_else(|| String::from("invalid SHA-256 fingerprint"))?;
    let canonical_fp = format_sha256_fingerprint(&digest);
    let token = format_tls_endpoint_token(host, port);

    let _guard = tls_store_file_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _ = rewrite_tls_store_entry_locked(path, &token, Some(&canonical_fp))?;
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
        check_known_tls_cert_store(&tmp, "192.168.0.11", 8443, &dig_a, true, false)
            .expect("first auto-TOFU connection must record pin");
        check_known_tls_cert_store(&tmp, "192.168.0.11", 8443, &dig_a, true, false)
            .expect("second TOFU connection with same cert must pass");
        let mitm = check_known_tls_cert_store(&tmp, "192.168.0.11", 8443, &dig_b, true, false);
        assert!(
            matches!(mitm, Err((TlsRejectKind::FingerprintChanged { .. }, _))),
            "changed TLS cert must be blocked as FingerprintChanged"
        );

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn interactive_tofu_prompts_on_new_self_signed_and_blocks_webpki_downgrade() {
        let cert_a = b"synology-nas-self-signed-v1";
        let cert_b = b"synology-nas-self-signed-v2";
        let dig_a = cert_sha256_digest(cert_a);
        let dig_b = cert_sha256_digest(cert_b);
        let fp_a = format_sha256_fingerprint(&dig_a);
        let fp_b = format_sha256_fingerprint(&dig_b);

        let tmp = std::env::temp_dir().join(format!(
            "velomount_tls_interactive_test_{}.txt",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);

        // 1. InteractiveTofu must NOT auto-accept a brand-new self-signed cert
        let res_new = check_known_tls_cert_store(&tmp, "192.168.0.50", 5006, &dig_a, false, false);
        assert!(
            matches!(res_new, Err((TlsRejectKind::UntrustedNew, _))),
            "expected UntrustedNew before user confirmation, got {res_new:?}"
        );

        // 2. After user clicks Yes -> pin is persisted -> subsequent connects pass silently
        record_trusted_tls_fingerprint(&tmp, "192.168.0.50", 5006, &fp_a).unwrap();
        check_known_tls_cert_store(&tmp, "192.168.0.50", 5006, &dig_a, false, false)
            .expect("pinned NAS cert must pass silently");

        // 3. If NAS cert rotates -> blocked with FingerprintChanged -> user approves replacement
        let res_rot = check_known_tls_cert_store(&tmp, "192.168.0.50", 5006, &dig_b, false, false);
        assert!(
            matches!(
                res_rot,
                Err((TlsRejectKind::FingerprintChanged { ref expected_sha256 }, _)) if expected_sha256 == &fp_a
            ),
            "expected FingerprintChanged with old fp, got {res_rot:?}"
        );
        record_trusted_tls_fingerprint(&tmp, "192.168.0.50", 5006, &fp_b).unwrap();
        check_known_tls_cert_store(&tmp, "192.168.0.50", 5006, &dig_b, false, false)
            .expect("replaced NAS cert must pass after user re-trust");

        // 4. WebPKI downgrade attack on a public HTTPS host must be blocked in BOTH modes!
        record_webpki_marker_if_absent(&tmp, "cloud.example.com", 443).unwrap();
        let downgrade_interactive =
            check_known_tls_cert_store(&tmp, "cloud.example.com", 443, &dig_a, false, false);
        assert!(
            matches!(downgrade_interactive, Err((TlsRejectKind::WebPkiDowngrade, _))),
            "InteractiveTofu must hard-block WebPKI -> self-signed downgrade"
        );
        let downgrade_auto =
            check_known_tls_cert_store(&tmp, "cloud.example.com", 443, &dig_a, true, false);
        assert!(
            matches!(downgrade_auto, Err((TlsRejectKind::WebPkiDowngrade, _))),
            "even auto TrustOnFirstUse must hard-block WebPKI -> self-signed downgrade"
        );

        // 5. Private/local vs public host classifier
        assert!(is_private_or_local_host("192.168.0.10"));
        assert!(is_private_or_local_host("10.0.0.5"));
        assert!(is_private_or_local_host("172.16.4.2"));
        assert!(is_private_or_local_host("100.64.12.3"));
        assert!(is_private_or_local_host("127.0.0.1"));
        assert!(is_private_or_local_host("[::1]"));
        assert!(is_private_or_local_host("synology.local"));
        assert!(is_private_or_local_host("my-nas"));
        assert!(!is_private_or_local_host("cloud.example.com"));
        assert!(!is_private_or_local_host("8.8.8.8"));
        assert!(!is_private_or_local_host("172.32.0.1"));

        // 6. Colon-hex display formatting
        let hex_str = format_sha256_colon_hex(&fp_a).expect("valid colon hex");
        assert_eq!(hex_str.len(), 32 * 3 - 1);
        assert_eq!(parse_sha256_pin_bytes(&hex_str), Some(dig_a));

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn webpki_marker_distinguishes_expired_cert_from_mitm_downgrade_and_resets_cleanly() {
        let cert_le_v1 = b"nas-letsencrypt-valid-2026-q1";
        let cert_le_v2 = b"nas-letsencrypt-renewed-2026-q2";
        let cert_attacker = b"rogue-wifi-self-signed-mitm";
        let dig_v1 = cert_sha256_digest(cert_le_v1);
        let dig_v2 = cert_sha256_digest(cert_le_v2);
        let dig_atk = cert_sha256_digest(cert_attacker);

        let tmp = std::env::temp_dir().join(format!(
            "velomount_tls_r1_expired_reset_{}.txt",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);

        assert!(!has_known_tls_entry(&tmp, "nas.example.com", 5006));

        // 1. First public WebPKI validation stores WEBPKI + last valid cert digest v1
        record_webpki_marker_with_digest(&tmp, "nas.example.com", 5006, &dig_v1).unwrap();
        assert!(has_known_tls_entry(&tmp, "nas.example.com", 5006));

        // 2. If the exact same cert v1 later expires -> classified as WebPkiCertExpired (NOT MITM!)
        let expired_same =
            check_known_tls_cert_store(&tmp, "nas.example.com", 5006, &dig_v1, false, true);
        assert!(
            matches!(expired_same, Err((TlsRejectKind::WebPkiCertExpired, _))),
            "expired same cert must report WebPkiCertExpired, got {expired_same:?}"
        );

        // 3. If an attacker replays a DIFFERENT expired cert -> still blocked as WebPkiDowngrade!
        let expired_other =
            check_known_tls_cert_store(&tmp, "nas.example.com", 5006, &dig_atk, false, true);
        assert!(
            matches!(expired_other, Err((TlsRejectKind::WebPkiDowngrade, _))),
            "foreign expired cert must remain WebPkiDowngrade, got {expired_other:?}"
        );

        // 4. Normal Let's Encrypt renewal updates the recorded last digest to v2
        record_webpki_marker_with_digest(&tmp, "nas.example.com", 5006, &dig_v2).unwrap();
        let expired_v2 =
            check_known_tls_cert_store(&tmp, "nas.example.com", 5006, &dig_v2, false, true);
        assert!(matches!(expired_v2, Err((TlsRejectKind::WebPkiCertExpired, _))));
        let downgrade_v1 =
            check_known_tls_cert_store(&tmp, "nas.example.com", 5006, &dig_v1, false, true);
        assert!(matches!(downgrade_v1, Err((TlsRejectKind::WebPkiDowngrade, _))));

        // 5. User explicitly resets host trust record -> entry removed, next connect prompts cleanly
        assert!(remove_known_tls_entry(&tmp, "nas.example.com", 5006).unwrap());
        assert!(!has_known_tls_entry(&tmp, "nas.example.com", 5006));
        assert!(!remove_known_tls_entry(&tmp, "nas.example.com", 5006).unwrap());
        let after_reset =
            check_known_tls_cert_store(&tmp, "nas.example.com", 5006, &dig_atk, false, false);
        assert!(matches!(after_reset, Err((TlsRejectKind::UntrustedNew, _))));

        let _ = fs::remove_file(&tmp);
    }
}
