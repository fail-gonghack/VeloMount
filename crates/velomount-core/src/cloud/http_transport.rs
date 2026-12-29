// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Custom OpenDAL `HttpTransport` & `reqwest::Client` factory supporting:
//! 1. **LAN Self-Signed TLS Pinning / TOFU** (`TlsCertPolicy` via `reqwest::ClientBuilder::tls_backend_preconfigured`)
//! 2. **Transparent HTTP Digest Authentication (`RFC 7616` / `RFC 2617`)** (`MD5`, `MD5-sess`,
//!    `SHA-256`, `SHA-256-sess`, `qop="auth"`, preemptive cached-nonce reuse for 0 extra RTTs)
//!    so NAS/IIS/Apache Digest-protected WebDAV and HTTP directory servers mount seamlessly.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use http::{HeaderValue, Request, Response, StatusCode};
use md5::Md5;
use opendal::{Buffer, Error as OdError, ErrorKind, HttpBody, HttpTransport, HttpTransporter};
use opendal_http_transport_reqwest::ReqwestTransport;
use sha2::{Digest, Sha256};

use crate::backend::{BackendError, BackendResult};
use crate::security::SecretString;
use crate::tls::{build_rustls_client_config, parse_http_endpoint_host_port, TlsCertPolicy, TlsPeerFingerprintSlot};

/// Builds a `reqwest::Client` configured with `TlsCertPolicy` for `endpoint`.
pub fn build_policy_reqwest_client(
    endpoint: &str,
    tls_policy: &TlsCertPolicy,
    connect_timeout: Duration,
) -> BackendResult<(reqwest::Client, Arc<TlsPeerFingerprintSlot>)> {
    let (host, port, _is_https) = parse_http_endpoint_host_port(endpoint)?;
    let (rustls_cfg, peer_slot) = build_rustls_client_config(tls_policy, &host, port)?;

    let client = reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .user_agent(concat!("VeloMount/", env!("CARGO_PKG_VERSION")))
        // Emit canonical Title-Case HTTP/1.1 header names (`Range:`, `Depth:`, `Destination:`,
        // `Content-Length:`, etc.). Standard RFC 9110 servers treat names case-insensitively,
        // while embedded servers such as MEGAcmd's `MegaHTTPServer` perform case-sensitive
        // `"Range"` lookups and ignore hyper's default lowercase `range:` header (returning
        // `200 OK` full bodies instead of `206 Partial Content`, breaking ranged reads > 256 KiB).
        .http1_title_case_headers()
        .tls_backend_preconfigured(rustls_cfg)
        .build()
        .map_err(|e| BackendError::Io(format!("failed building HTTP client: {e}")))?;

    Ok((client, peer_slot))
}

/// Builds an OpenDAL `HttpTransporter` enforcing `tls_policy` and optional RFC 7616 HTTP Digest
/// authentication fallback whenever `credentials` (`username`, `password`) are supplied.
pub fn build_opendal_http_transporter(
    endpoint: &str,
    tls_policy: &TlsCertPolicy,
    digest_credentials: Option<(String, SecretString)>,
) -> BackendResult<(HttpTransporter, Arc<TlsPeerFingerprintSlot>)> {
    let (transporter, _client, peer_slot, _digest) =
        build_opendal_http_transporter_shared(endpoint, tls_policy, digest_credentials)?;
    Ok((transporter, peer_slot))
}

/// Same as `build_opendal_http_transporter`, also returning the underlying `reqwest::Client`
/// and shared `DigestAuthState` so companion clients (such as `WebDavDavClient`) reuse a single
/// TCP/TLS connection pool, Anti-Split-MITM fingerprint slot, and Digest nonce cache.
#[allow(clippy::type_complexity)]
pub(crate) fn build_opendal_http_transporter_shared(
    endpoint: &str,
    tls_policy: &TlsCertPolicy,
    digest_credentials: Option<(String, SecretString)>,
) -> BackendResult<(
    HttpTransporter,
    reqwest::Client,
    Arc<TlsPeerFingerprintSlot>,
    Option<Arc<DigestAuthState>>,
)> {
    let (client, peer_slot) =
        build_policy_reqwest_client(endpoint, tls_policy, Duration::from_secs(15))?;
    let digest = digest_credentials.map(|(user, pass)| {
        Arc::new(DigestAuthState {
            username: user,
            password: pass,
            state: Mutex::new(None),
        })
    });
    let inner = ReqwestTransport::new(client.clone());
    let transport = VeloHttpTransport {
        inner,
        digest: digest.clone(),
    };
    Ok((HttpTransporter::new(transport), client, peer_slot, digest))
}

#[derive(Clone)]
struct VeloHttpTransport {
    inner: ReqwestTransport,
    digest: Option<Arc<DigestAuthState>>,
}

pub(crate) struct DigestAuthState {
    username: String,
    password: SecretString,
    /// Atomically pairs the latest server `DigestChallenge` with its monotonic `nc` counter.
    state: Mutex<Option<(DigestChallenge, u32)>>,
}

impl DigestAuthState {
    pub(crate) fn new(username: String, password: SecretString) -> Self {
        Self {
            username,
            password,
            state: Mutex::new(None),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct DigestChallenge {
    pub realm: String,
    pub nonce: String,
    pub opaque: Option<String>,
    pub algorithm: DigestAlgo,
    pub qop_auth: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DigestAlgo {
    Md5,
    Md5Sess,
    Sha256,
    Sha256Sess,
}

impl DigestAlgo {
    fn as_header_str(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Md5Sess => "MD5-sess",
            Self::Sha256 => "SHA-256",
            Self::Sha256Sess => "SHA-256-sess",
        }
    }

    fn hash_hex(self, data: &[u8]) -> String {
        match self {
            Self::Md5 | Self::Md5Sess => {
                let mut h = Md5::new();
                h.update(data);
                hex_lower(&h.finalize())
            }
            Self::Sha256 | Self::Sha256Sess => {
                let mut h = Sha256::new();
                h.update(data);
                hex_lower(&h.finalize())
            }
        }
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn random_cnonce_hex() -> String {
    let mut buf = [0u8; 8];
    let _ = getrandom::fill(&mut buf);
    hex_lower(&buf)
}

/// Locates the start of the `Digest ` auth-param list inside an RFC 9110 `WWW-Authenticate`
/// header, supporting both standalone (`Digest realm=...`) and combined multi-challenge headers
/// (`Basic realm="NAS", Digest realm="NAS", nonce=..., qop="auth"`), while ignoring `"Digest "`
/// appearing inside quoted strings.
fn find_digest_params_slice(header_val: &str) -> Option<&str> {
    let bytes = header_val.as_bytes();
    let mut i = 0;
    let mut in_quotes = false;
    let mut at_challenge_start = true;

    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_quotes = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_quotes = true;
            at_challenge_start = false;
            i += 1;
            continue;
        }
        if b == b',' {
            at_challenge_start = true;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if at_challenge_start
            && header_val
                .get(i..i + 7)
                .is_some_and(|s| s.eq_ignore_ascii_case("Digest "))
        {
            return Some(&header_val[i + 7..]);
        }
        at_challenge_start = false;
        i += 1;
    }
    None
}

/// Parses an HTTP `WWW-Authenticate: Digest ...` challenge header (RFC 7616 / RFC 2617 / RFC 9110).
pub(crate) fn parse_digest_challenge(header_val: &str) -> Option<DigestChallenge> {
    let rest = find_digest_params_slice(header_val)?;

    let params = parse_auth_kv_pairs(rest);
    let realm = params.get("realm")?.clone();
    let nonce = params.get("nonce")?.clone();
    let opaque = params.get("opaque").cloned();

    let algorithm = match params
        .get("algorithm")
        .map(|s| s.to_ascii_uppercase())
        .as_deref()
    {
        None | Some("MD5") => DigestAlgo::Md5,
        Some("MD5-SESS") => DigestAlgo::Md5Sess,
        Some("SHA-256") => DigestAlgo::Sha256,
        Some("SHA-256-SESS") => DigestAlgo::Sha256Sess,
        _ => return None,
    };

    let qop_auth = params
        .get("qop")
        .is_some_and(|q| q.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("auth")));

    Some(DigestChallenge {
        realm,
        nonce,
        opaque,
        algorithm,
        qop_auth,
    })
}

fn parse_auth_kv_pairs(input: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b',' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let k_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = input[k_start..i].trim().to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            // Two whitespace-separated tokens before `=` (e.g. `, Basic realm="..."`) marks the
            // start of a subsequent RFC 9110 auth challenge — stop parsing this Digest challenge.
            if i < bytes.len() && bytes[i] != b',' {
                break;
            }
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            continue;
        }
        i += 1; // skip '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut val = String::new();
        if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    val.push(bytes[i + 1] as char);
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    // Advance by full UTF-8 char
                    let ch = input[i..].chars().next().unwrap_or('\0');
                    val.push(ch);
                    i += ch.len_utf8();
                }
            }
        } else {
            let v_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            val.push_str(input[v_start..i].trim());
        }
        if !key.is_empty() {
            map.insert(key, val);
        }
    }
    map
}

fn escape_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Computes an RFC 7616 / RFC 2617 `Authorization: Digest ...` header value.
pub(crate) fn build_digest_authorization_header(
    ch: &DigestChallenge,
    username: &str,
    password: &str,
    method: &str,
    uri_path_and_query: &str,
    nc: u32,
) -> String {
    let cnonce = random_cnonce_hex();
    let nc_hex = format!("{nc:08x}");

    let ha1_base = ch
        .algorithm
        .hash_hex(format!("{username}:{}:{password}", ch.realm).as_bytes());
    let ha1 = match ch.algorithm {
        DigestAlgo::Md5Sess | DigestAlgo::Sha256Sess => ch
            .algorithm
            .hash_hex(format!("{ha1_base}:{}:{cnonce}", ch.nonce).as_bytes()),
        DigestAlgo::Md5 | DigestAlgo::Sha256 => ha1_base,
    };

    let ha2 = ch
        .algorithm
        .hash_hex(format!("{method}:{uri_path_and_query}").as_bytes());

    let response = if ch.qop_auth {
        ch.algorithm
            .hash_hex(format!("{ha1}:{}:{nc_hex}:{cnonce}:auth:{ha2}", ch.nonce).as_bytes())
    } else {
        ch.algorithm
            .hash_hex(format!("{ha1}:{}:{ha2}", ch.nonce).as_bytes())
    };

    let mut hdr = format!(
        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", algorithm={}, response=\"{}\"",
        escape_quoted(username),
        escape_quoted(&ch.realm),
        escape_quoted(&ch.nonce),
        escape_quoted(uri_path_and_query),
        ch.algorithm.as_header_str(),
        response,
    );
    if ch.qop_auth {
        hdr.push_str(&format!(", qop=auth, nc={nc_hex}, cnonce=\"{cnonce}\""));
    }
    if let Some(ref opq) = ch.opaque {
        hdr.push_str(&format!(", opaque=\"{}\"", escape_quoted(opq)));
    }
    hdr
}

impl DigestAuthState {
    pub(crate) fn preemptive_header(&self, method: &str, uri_pq: &str) -> Option<HeaderValue> {
        let (ch, nc) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let (ref ch, ref mut last_nc) = *guard.as_mut()?;
            *last_nc = last_nc.wrapping_add(1).max(1);
            (ch.clone(), *last_nc)
        };
        let val = build_digest_authorization_header(
            &ch,
            &self.username,
            self.password.expose(),
            method,
            uri_pq,
            nc,
        );
        HeaderValue::from_str(&val).ok()
    }

    pub(crate) fn update_and_sign(&self, resp_headers: &http::HeaderMap, method: &str, uri_pq: &str) -> Option<HeaderValue> {
        for hv in resp_headers.get_all(WWW_AUTHENTICATE) {
            let Ok(s) = hv.to_str() else {
                continue;
            };
            if let Some(ch) = parse_digest_challenge(s) {
                let nc = {
                    let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    match guard.as_mut() {
                        Some((existing, last_nc)) if existing.nonce == ch.nonce => {
                            *last_nc = last_nc.wrapping_add(1).max(1);
                            *last_nc
                        }
                        _ => {
                            *guard = Some((ch.clone(), 1));
                            1
                        }
                    }
                };
                let val = build_digest_authorization_header(
                    &ch,
                    &self.username,
                    self.password.expose(),
                    method,
                    uri_pq,
                    nc,
                );
                return HeaderValue::from_str(&val).ok();
            }
        }
        None
    }
}

fn clone_request_with_auth(
    parts: &http::request::Parts,
    body: &Buffer,
    override_auth: Option<HeaderValue>,
) -> Result<Request<Buffer>, OdError> {
    let mut builder = Request::builder()
        .method(parts.method.clone())
        .uri(parts.uri.clone())
        .version(parts.version);
    if let Some(headers) = builder.headers_mut() {
        *headers = parts.headers.clone();
        if let Some(hv) = override_auth {
            headers.insert(AUTHORIZATION, hv);
        }
    }
    builder.body(body.clone()).map_err(|e| {
        OdError::new(ErrorKind::Unexpected, "failed cloning HTTP request for Digest retry")
            .set_source(e)
    })
}

impl HttpTransport for VeloHttpTransport {
    async fn fetch(&self, req: Request<Buffer>) -> Result<Response<HttpBody>, OdError> {
        let Some(ref digest) = self.digest else {
            return self.inner.fetch(req).await;
        };

        let (parts, body) = req.into_parts();
        let method_str = parts.method.as_str().to_string();
        let uri_pq = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/")
            .to_string();

        let initial_override = digest.preemptive_header(&method_str, &uri_pq);
        let first_req = clone_request_with_auth(&parts, &body, initial_override)?;
        let resp = self.inner.fetch(first_req).await?;

        if resp.status() != StatusCode::UNAUTHORIZED {
            return Ok(resp);
        }

        let Some(digest_hv) = digest.update_and_sign(resp.headers(), &method_str, &uri_pq) else {
            return Ok(resp);
        };

        let retry_req = clone_request_with_auth(&parts, &body, Some(digest_hv))?;
        self.inner.fetch(retry_req).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc7616_digest_challenge_and_computes_response() {
        let hdr = r#"Digest realm="VeloRealm", qop="auth, auth-int", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093", opaque="5ccc069c403ebaf9f0171e9517f40e41", algorithm=MD5"#;
        let ch = parse_digest_challenge(hdr).expect("must parse Digest challenge");
        assert_eq!(ch.realm, "VeloRealm");
        assert_eq!(ch.algorithm, DigestAlgo::Md5);
        assert!(ch.qop_auth);
        assert_eq!(ch.opaque.as_deref(), Some("5ccc069c403ebaf9f0171e9517f40e41"));

        let auth = build_digest_authorization_header(
            &ch,
            "velouser",
            "velopass123!",
            "PROPFIND",
            "/remote.php/dav/",
            1,
        );
        assert!(auth.starts_with("Digest username=\"velouser\""));
        assert!(auth.contains("qop=auth, nc=00000001"));
        assert!(auth.contains("uri=\"/remote.php/dav/\""));
    }

    #[test]
    fn parses_rfc9110_combined_multi_challenge_www_authenticate_headers() {
        // Basic followed by Digest in a single combined header
        let hdr1 = r#"Basic realm="NAS", Digest realm="DigestRealm", nonce="abc123", qop="auth", algorithm=SHA-256"#;
        let ch1 = parse_digest_challenge(hdr1).expect("must extract Digest after Basic");
        assert_eq!(ch1.realm, "DigestRealm");
        assert_eq!(ch1.nonce, "abc123");
        assert_eq!(ch1.algorithm, DigestAlgo::Sha256);
        assert!(ch1.qop_auth);

        // Quoted "Digest " inside Basic realm must NOT fool the scanner
        let hdr2 = r#"Basic realm="Digest trap", Digest realm="RealRealm", nonce="xyz789", qop="auth""#;
        let ch2 = parse_digest_challenge(hdr2).expect("must skip quoted Digest text");
        assert_eq!(ch2.realm, "RealRealm");
        assert_eq!(ch2.nonce, "xyz789");

        // Digest followed by Basic must stop before Basic's realm parameter overwrites Digest's realm!
        let hdr3 = r#"Digest realm="FirstDigest", nonce="nnn111", qop="auth", Basic realm="OtherBasic""#;
        let ch3 = parse_digest_challenge(hdr3).expect("must stop before trailing Basic challenge");
        assert_eq!(ch3.realm, "FirstDigest");
        assert_eq!(ch3.nonce, "nnn111");
    }
}
