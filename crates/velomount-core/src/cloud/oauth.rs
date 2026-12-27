// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! RFC 8252 Native App OAuth 2.0 Loopback (`127.0.0.1`) + RFC 7636 PKCE (`S256`) browser sign-in
//! helper for Google Drive, Microsoft OneDrive, and Dropbox.
//!
//! Strictly `#![forbid(unsafe_code)]`, binds exclusively to `127.0.0.1`, verifies CSRF `state` in
//! constant time, ignores stray browser `/favicon.ico` probes, and wraps returned tokens in
//! memory-zeroizing `SecretString`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

use crate::cloud::ensure_cloud_runtime_initialized;
use crate::security::SecretString;

/// Default well-known desktop OAuth2 loopback callback port (falls back to ephemeral port if busy).
pub const DEFAULT_OAUTH_CALLBACK_PORT: u16 = 53682;

/// Exact 5 Dropbox Individual Scopes required by VeloMount.
///
/// Explicitly passing only Individual Scopes on `/oauth2/authorize` guarantees that even if a user
/// accidentally checks Team/Business scopes (`team_*`, `files.team_*`, `members.*`, `groups.*`,
/// `files.permanent_delete`) in the Dropbox Developer Console, Dropbox never forces a Business
/// Team Admin login (`"업무용 계정으로 로그인하세요."`) on personal accounts.
pub const DROPBOX_INDIVIDUAL_SCOPES: &str =
    "account_info.read files.metadata.read files.metadata.write files.content.read files.content.write";

/// Supported OAuth 2.0 cloud storage providers for interactive PKCE browser sign-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OAuthProvider {
    GoogleDrive,
    OneDrive,
    Dropbox,
}

impl OAuthProvider {
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::GoogleDrive => "Google Drive",
            Self::OneDrive => "Microsoft OneDrive",
            Self::Dropbox => "Dropbox",
        }
    }

    const fn auth_endpoint(self) -> &'static str {
        match self {
            Self::GoogleDrive => "https://accounts.google.com/o/oauth2/v2/auth",
            Self::OneDrive => "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
            Self::Dropbox => "https://www.dropbox.com/oauth2/authorize",
        }
    }

    const fn token_endpoint(self) -> &'static str {
        match self {
            Self::GoogleDrive => "https://oauth2.googleapis.com/token",
            Self::OneDrive => "https://login.microsoftonline.com/common/oauth2/v2.0/token",
            Self::Dropbox => "https://api.dropboxapi.com/oauth2/token",
        }
    }

    /// OAuth2 scope parameter requested on `/authorize`.
    ///
    /// For Dropbox, we explicitly request only the 5 Individual Scopes VeloMount uses rather than
    /// omitting `scope`. When `scope` is omitted, Dropbox requests *every* checkbox enabled in the
    /// user's App Console — so if a user accidentally checked any Team/Business scope, Dropbox
    /// rejects personal accounts with `"업무용 계정으로 로그인하세요."` ("Please sign in with a work
    /// account"). Explicitly listing only Individual Scopes prevents Team-Scope login loops while
    /// catching missing required file scopes immediately via `invalid_scope`.
    const fn scope(self) -> &'static str {
        match self {
            Self::GoogleDrive => "https://www.googleapis.com/auth/drive",
            Self::OneDrive => "Files.ReadWrite offline_access",
            Self::Dropbox => DROPBOX_INDIVIDUAL_SCOPES,
        }
    }
}

/// Parameters for launching an interactive PKCE loopback OAuth 2.0 browser sign-in flow.
#[derive(Clone, Debug)]
pub struct OAuthPkceRequest {
    pub provider: OAuthProvider,
    pub client_id: String,
    /// Required for Google Desktop/Web OAuth clients; optional for Microsoft native/public apps.
    pub client_secret: Option<SecretString>,
    /// Preferred loopback callback port (default: `53682`, falls back to OS ephemeral port `0`).
    pub preferred_port: u16,
    /// Maximum time to wait for the user to complete sign-in in their browser (default: 180s).
    pub timeout: Duration,
    /// Optional token endpoint override for local automated testing.
    pub token_endpoint_override: Option<String>,
}

impl OAuthPkceRequest {
    pub fn new(
        provider: OAuthProvider,
        client_id: impl Into<String>,
        client_secret: Option<SecretString>,
    ) -> Self {
        Self {
            provider,
            client_id: client_id.into(),
            client_secret,
            preferred_port: DEFAULT_OAUTH_CALLBACK_PORT,
            timeout: Duration::from_secs(180),
            token_endpoint_override: None,
        }
    }
}

/// OAuth 2.0 tokens obtained from completing the PKCE authorization code exchange.
#[derive(Clone, Debug)]
pub struct OAuthTokenResult {
    pub access_token: SecretString,
    /// Long-lived refresh token for automatic silent access-token renewal.
    pub refresh_token: Option<SecretString>,
    pub expires_in: Option<u64>,
}

/// Parsed client credentials from Google Cloud Console's `client_secret_*.json` download.
#[derive(Clone, Debug)]
pub struct ImportedGoogleClient {
    pub client_id: String,
    pub client_secret: SecretString,
}

#[derive(Deserialize)]
struct GoogleClientJsonOuter {
    installed: Option<GoogleClientJsonInner>,
    web: Option<GoogleClientJsonInner>,
}

#[derive(Deserialize)]
struct GoogleClientJsonInner {
    client_id: String,
    #[serde(default)]
    client_secret: String,
}

/// Parses a Google Cloud Console OAuth 2.0 client JSON file (`installed` Desktop app or `web`).
pub fn parse_google_client_secret_json(raw_json: &str) -> Result<ImportedGoogleClient, String> {
    let outer: GoogleClientJsonOuter = serde_json::from_str(raw_json)
        .map_err(|e| format!("Google OAuth JSON 형식이 올바르지 않습니다: {e}"))?;
    let inner = outer
        .installed
        .or(outer.web)
        .ok_or_else(|| {
            String::from(
                "JSON에 'installed'(데스크톱 앱) 또는 'web' OAuth 클라이언트 섹션이 없습니다.",
            )
        })?;

    let cid = inner.client_id.trim();
    if cid.is_empty() {
        return Err(String::from("JSON 파일에 client_id가 비어 있습니다."));
    }
    let csec = inner.client_secret.trim();
    if csec.is_empty() {
        return Err(String::from(
            "JSON 파일에 client_secret이 없습니다. 데스크톱 앱(Desktop app) OAuth 클라이언트를 사용해 주세요.",
        ));
    }

    Ok(ImportedGoogleClient {
        client_id: cid.to_string(),
        client_secret: SecretString::new(csec),
    })
}

/// Computes the RFC 7636 `S256` PKCE `code_challenge = BASE64URL_NOPAD(SHA256(code_verifier))`.
pub fn pkce_s256_challenge(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn generate_random_b64url(num_bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::fill(&mut buf).map_err(|e| format!("OS 난수 생성 실패: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(&buf))
}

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

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
    error: Option<String>,
    error_description: Option<String>,
}

/// Runs a full RFC 8252 loopback + RFC 7636 PKCE (`S256`) browser sign-in flow synchronously.
///
/// 1. Binds an ephemeral local HTTP listener strictly on `127.0.0.1` (`preferred_port`, or OS port `0`).
/// 2. Invokes `open_browser(auth_url)` to launch the user's system browser.
/// 3. Waits for the OAuth2 redirect callback (poll-checking `cancel` every 250ms).
/// 4. Verifies CSRF `state`, exchanges the authorization `code` + PKCE `code_verifier` at the
///    provider's HTTPS `/token` endpoint, responds to the browser with a clean Korean status page,
///    and returns memory-zeroizing `OAuthTokenResult`.
pub fn run_pkce_browser_login<F>(
    req: OAuthPkceRequest,
    cancel: Arc<AtomicBool>,
    open_browser: F,
) -> Result<OAuthTokenResult, String>
where
    F: FnOnce(&str),
{
    ensure_cloud_runtime_initialized();

    let client_id = req.client_id.trim().to_string();
    if client_id.is_empty() {
        return Err(format!(
            "{} OAuth Client ID를 먼저 입력하거나 client_secret JSON 파일을 불러와 주세요.",
            req.provider.display_name()
        ));
    }
    if req.provider == OAuthProvider::GoogleDrive
        && req.client_secret.as_ref().is_none_or(SecretString::is_empty)
    {
        return Err(String::from(
            "Google 데스크톱 앱 OAuth 인증에는 Client Secret이 필요합니다. 'JSON 불러오기' 또는 'Client Secret 입력'을 먼저 설정해 주세요.",
        ));
    }

    // 256-bit PKCE verifier (43 base64url chars) + 192-bit CSRF state
    let code_verifier = generate_random_b64url(32)?;
    let code_challenge = pkce_s256_challenge(&code_verifier);
    let expected_state = generate_random_b64url(24)?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("OAuth 런타임 초기화 실패: {e}"))?;

    rt.block_on(async move {
        // Bind strictly to loopback `127.0.0.1`.
        // Note: Dropbox enforces exact-match Redirect URIs including port (`http://127.0.0.1:53682/callback`),
        // so when `preferred_port != 0` on Dropbox we report a clear port conflict instead of silently
        // falling back to a random port that Dropbox would reject in the browser.
        let listener = match TcpListener::bind(("127.0.0.1", req.preferred_port)).await {
            Ok(l) => l,
            Err(bind_err) => {
                if req.provider == OAuthProvider::Dropbox && req.preferred_port != 0 {
                    return Err(format!(
                        "Dropbox OAuth 콜백 포트(127.0.0.1:{})가 다른 프로그램에서 사용 중입니다 ({bind_err}). 잠시 후 다시 시도해 주세요.",
                        req.preferred_port
                    ));
                }
                TcpListener::bind(("127.0.0.1", 0))
                    .await
                    .map_err(|e| format!("로컬 콜백 서버(127.0.0.1) 바인딩 실패: {e}"))?
            }
        };
        let port = listener
            .local_addr()
            .map_err(|e| format!("콜백 포트 확인 실패: {e}"))?
            .port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");

        // Build standards-compliant PKCE S256 authorization URL
        let mut params: Vec<(&str, &str)> = vec![
            ("client_id", &client_id),
            ("redirect_uri", &redirect_uri),
            ("response_type", "code"),
            ("scope", req.provider.scope()),
            ("state", &expected_state),
            ("code_challenge", &code_challenge),
            ("code_challenge_method", "S256"),
        ];
        match req.provider {
            OAuthProvider::GoogleDrive => {
                // `access_type=offline` + `prompt=consent` ensures Google ALWAYS issues a Refresh Token!
                params.push(("access_type", "offline"));
                params.push(("prompt", "consent"));
            }
            OAuthProvider::OneDrive => {
                params.push(("prompt", "select_account"));
            }
            OAuthProvider::Dropbox => {
                // `token_access_type=offline` instructs Dropbox to issue a long-lived `refresh_token`.
                params.push(("token_access_type", "offline"));
            }
        }

        let auth_url = Url::parse_with_params(req.provider.auth_endpoint(), &params)
            .map_err(|e| format!("인증 URL 생성 실패: {e}"))?;

        // Open the user's default browser
        open_browser(auth_url.as_str());

        let deadline = Instant::now() + req.timeout;
        loop {
            if cancel.load(Ordering::Acquire) {
                return Err(String::from("브라우저 로그인이 취소되었습니다."));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(String::from(
                    "브라우저 로그인 대기 시간이 초과되었습니다. 다시 시도해 주세요.",
                ));
            }
            let step = Duration::from_millis(250).min(deadline.duration_since(now));

            let accept_res = tokio::time::timeout(step, listener.accept()).await;
            let Ok(Ok((mut sock, _peer))) = accept_res else {
                continue;
            };

            let Some(req_target) = read_callback_request_target(&mut sock).await else {
                continue;
            };

            // Browsers routinely probe `/favicon.ico` alongside `/callback` — ignore cleanly!
            let path_only = req_target.split('?').next().unwrap_or("");
            if path_only != "/callback" && path_only != "/" {
                let _ = write_html_response(&mut sock, 404, "Not Found", "Not Found").await;
                continue;
            }

            let parsed_cb = Url::parse(&format!("http://127.0.0.1:{port}{req_target}"))
                .map_err(|e| format!("콜백 URL 파싱 오류: {e}"))?;

            let mut code_opt = None;
            let mut state_opt = None;
            let mut err_opt = None;
            let mut err_desc_opt = None;
            for (k, v) in parsed_cb.query_pairs() {
                match k.as_ref() {
                    "code" => code_opt = Some(v.into_owned()),
                    "state" => state_opt = Some(v.into_owned()),
                    "error" => err_opt = Some(v.into_owned()),
                    "error_description" => err_desc_opt = Some(v.into_owned()),
                    _ => {}
                }
            }

            if let Some(err_code) = err_opt {
                let detail = err_desc_opt.unwrap_or_else(|| err_code.clone());
                let is_dbx_invalid_scope =
                    req.provider == OAuthProvider::Dropbox && err_code == "invalid_scope";
                let friendly = if is_dbx_invalid_scope {
                    format!(
                        "Dropbox 앱 권한(Permissions) 설정이 누락되었거나 저장되지 않았습니다 ({detail}). \
                         Dropbox 개발자 콘솔 [권한(Permissions)] 탭에서 필수 5개 항목\
                         (account_info.read, files.metadata.read, files.metadata.write, files.content.read, files.content.write)\
                         을 모두 체크한 뒤 우측 상단 [변경사항 저장](또는 하단 [Submit]) 버튼을 눌러 저장하고 다시 로그인해 주세요."
                    )
                } else {
                    format!("인증이 거부되거나 취소되었습니다 ({detail}).")
                };
                let html = build_result_html(false, req.provider.display_name(), &friendly);
                let _ = write_html_response(&mut sock, 400, "Bad Request", &html).await;
                return Err(if is_dbx_invalid_scope {
                    friendly
                } else {
                    format!("브라우저 인증 오류: {detail}")
                });
            }

            let got_state = state_opt.unwrap_or_default();
            if !ct_eq(got_state.as_bytes(), expected_state.as_bytes()) {
                let html = build_result_html(
                    false,
                    req.provider.display_name(),
                    "보안 상태 토큰(state)이 일치하지 않아 요청을 차단했습니다.",
                );
                let _ = write_html_response(&mut sock, 400, "Bad Request", &html).await;
                return Err(String::from(
                    "OAuth CSRF state 검증 실패: 유효하지 않은 콜백입니다.",
                ));
            }

            let Some(auth_code) = code_opt.filter(|c| !c.is_empty()) else {
                let html = build_result_html(
                    false,
                    req.provider.display_name(),
                    "인가 코드(code)가 전달되지 않았습니다.",
                );
                let _ = write_html_response(&mut sock, 400, "Bad Request", &html).await;
                return Err(String::from("OAuth 콜백에 인가 코드(code)가 없습니다."));
            };

            // Exchange authorization code + PKCE verifier for access_token & refresh_token
            let token_url = req
                .token_endpoint_override
                .as_deref()
                .unwrap_or_else(|| req.provider.token_endpoint());

            match exchange_code_for_tokens(
                token_url,
                &client_id,
                req.client_secret.as_ref(),
                &auth_code,
                &redirect_uri,
                &code_verifier,
            )
            .await
            {
                Ok(tokens) => {
                    let msg = if tokens.refresh_token.is_some() {
                        "로그인 및 자동 갱신(Refresh Token) 등록이 완료되었습니다. 이 브라우저 탭을 닫고 VeloMount로 돌아가세요."
                    } else {
                        "임시 Access Token 발급이 완료되었습니다. 이 탭을 닫고 VeloMount로 돌아가세요."
                    };
                    let html = build_result_html(true, req.provider.display_name(), msg);
                    let _ = write_html_response(&mut sock, 200, "OK", &html).await;
                    return Ok(tokens);
                }
                Err(err_msg) => {
                    let html = build_result_html(false, req.provider.display_name(), &err_msg);
                    let _ = write_html_response(&mut sock, 500, "Internal Server Error", &html)
                        .await;
                    return Err(err_msg);
                }
            }
        }
    })
}

async fn exchange_code_for_tokens(
    token_url: &str,
    client_id: &str,
    client_secret: Option<&SecretString>,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<OAuthTokenResult, String> {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer
        .append_pair("grant_type", "authorization_code")
        .append_pair("client_id", client_id)
        .append_pair("code", code)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("code_verifier", code_verifier);
    if let Some(sec) = client_secret.filter(|s| !s.is_empty()) {
        serializer.append_pair("client_secret", sec.expose());
    }
    let form_body = serializer.finish();

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| format!("HTTPS 클라이언트 생성 실패: {e}"))?;

    let resp = client
        .post(token_url)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Accept", "application/json")
        .body(form_body)
        .send()
        .await
        .map_err(|e| format!("토큰 교환 서버 요청 실패: {e}"))?;

    let status = resp.status();
    let body_bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("토큰 응답 수신 실패: {e}"))?;

    let parsed: OAuthTokenResponse = serde_json::from_slice(&body_bytes).map_err(|e| {
        format!(
            "토큰 응답 JSON 파싱 실패 (HTTP {}): {e}",
            status.as_u16()
        )
    })?;

    if !status.is_success() || parsed.error.is_some() {
        let code_str = parsed.error.unwrap_or_else(|| status.to_string());
        let desc = parsed
            .error_description
            .unwrap_or_else(|| String::from("상세 설명 없음"));
        return Err(format!("토큰 발급 거부 ({code_str}): {desc}"));
    }

    let access_token = parsed
        .access_token
        .filter(|s| !s.is_empty())
        .map(SecretString::new)
        .ok_or_else(|| String::from("응답에 access_token이 포함되어 있지 않습니다."))?;
    let refresh_token = parsed
        .refresh_token
        .filter(|s| !s.is_empty())
        .map(SecretString::new);

    Ok(OAuthTokenResult {
        access_token,
        refresh_token,
        expires_in: parsed.expires_in,
    })
}

async fn read_callback_request_target(sock: &mut tokio::net::TcpStream) -> Option<String> {
    let mut raw = Vec::with_capacity(2048);
    let mut buf = [0u8; 1024];
    let read_res = tokio::time::timeout(Duration::from_secs(5), async {
        while raw.len() < 16 * 1024 {
            let n = sock.read(&mut buf).await.ok()?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        Some(())
    })
    .await;
    read_res.ok()??;

    let text = String::from_utf8_lossy(&raw);
    let first_line = text.lines().next()?;
    let mut parts = first_line.split_whitespace();
    let method = parts.next()?;
    if method != "GET" {
        return None;
    }
    let target = parts.next()?;
    Some(target.to_string())
}

async fn write_html_response(
    sock: &mut tokio::net::TcpStream,
    status: u16,
    reason: &str,
    html: &str,
) -> std::io::Result<()> {
    let body = html.as_bytes();
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    sock.write_all(resp.as_bytes()).await?;
    sock.write_all(body).await?;
    sock.flush().await
}

fn html_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn build_result_html(ok: bool, provider: &str, message: &str) -> String {
    let accent = if ok { "#10B981" } else { "#EF4444" };
    let title = if ok {
        format!("{provider} 인증 완료")
    } else {
        format!("{provider} 인증 실패")
    };
    let safe_msg = html_escape(message);
    format!(
        "<!DOCTYPE html><html lang=\"ko\"><head><meta charset=\"utf-8\">\
         <title>VeloMount — {title}</title>\
         <style>body{{font-family:'Malgun Gothic','Segoe UI',sans-serif;background:#F8FAFC;\
         display:flex;align-items:center;justify-content:center;height:100vh;margin:0;color:#0F172A;}}\
         .card{{background:#FFF;border-radius:14px;padding:32px 36px;max-width:460px;\
         box-shadow:0 10px 30px rgba(15,23,42,.08);border-top:5px solid {accent};}}\
         h1{{margin:0 0 12px;font-size:20px;color:{accent};}}p{{margin:0;line-height:1.6;font-size:14px;}}</style>\
         </head><body><div class=\"card\"><h1>VeloMount — {title}</h1><p>{safe_msg}</p></div></body></html>"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn pkce_s256_matches_rfc7636_appendix_b_vector() {
        // RFC 7636 Appendix B official test vector
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(pkce_s256_challenge(verifier), expected);
    }

    #[test]
    fn parses_google_installed_and_web_client_secret_json() {
        let desktop_json = r#"{
            "installed": {
                "client_id": "123456.apps.googleusercontent.com",
                "client_secret": "GOCSPX-TestDesktopSecret",
                "redirect_uris": ["http://localhost"]
            }
        }"#;
        let parsed = parse_google_client_secret_json(desktop_json).unwrap();
        assert_eq!(parsed.client_id, "123456.apps.googleusercontent.com");
        assert_eq!(parsed.client_secret.expose(), "GOCSPX-TestDesktopSecret");

        let web_json = r#"{
            "web": {
                "client_id": "999999.apps.googleusercontent.com",
                "client_secret": "GOCSPX-TestWebSecret"
            }
        }"#;
        let parsed_web = parse_google_client_secret_json(web_json).unwrap();
        assert_eq!(parsed_web.client_id, "999999.apps.googleusercontent.com");

        assert!(parse_google_client_secret_json("{}").is_err());
    }

    #[test]
    fn pkce_loopback_end_to_end_ignores_favicon_verifies_pkce_and_exchanges_refresh_token() {
        // Start a mock OAuth2 token server that validates `code_verifier` against `code_challenge`
        let srv_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let captured_challenge = Arc::new(std::sync::Mutex::new(String::new()));
        let challenge_srv = captured_challenge.clone();

        let token_url = srv_rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();

            tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = sock.read(&mut buf).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let hdrs = String::from_utf8_lossy(&raw[..header_end]);
                    let cl: usize = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    let mut body = raw[header_end..].to_vec();
                    while body.len() < cl {
                        let n = sock.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&buf[..n]);
                    }
                    let form: HashMap<String, String> =
                        url::form_urlencoded::parse(&body[..cl]).into_owned().collect();

                    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                    let expected_ch = challenge_srv.lock().unwrap().clone();
                    assert_eq!(
                        pkce_s256_challenge(&verifier),
                        expected_ch,
                        "PKCE S256 verifier must match original challenge"
                    );
                    assert_eq!(form.get("client_secret").map(String::as_str), Some("GOCSPX-mock"));
                    assert_eq!(form.get("code").map(String::as_str), Some("mock-auth-code-99"));

                    let json = r#"{"access_token":"ya29.mock_access","refresh_token":"1//mock_refresh_forever","expires_in":3599}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                        json.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                }
            });

            format!("http://127.0.0.1:{port}/token")
        });

        let mut req = OAuthPkceRequest::new(
            OAuthProvider::GoogleDrive,
            "123.apps.googleusercontent.com",
            Some(SecretString::new("GOCSPX-mock")),
        );
        req.preferred_port = 0; // Ephemeral port for deterministic test isolation
        req.timeout = Duration::from_secs(10);
        req.token_endpoint_override = Some(token_url);

        let cancel = Arc::new(AtomicBool::new(false));
        let challenge_capture = captured_challenge.clone();

        let result = run_pkce_browser_login(req, cancel, move |auth_url| {
            let parsed = Url::parse(auth_url).unwrap();
            let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
            assert_eq!(params.get("access_type").map(String::as_str), Some("offline"));
            assert_eq!(params.get("prompt").map(String::as_str), Some("consent"));
            assert_eq!(params.get("code_challenge_method").map(String::as_str), Some("S256"));

            *challenge_capture.lock().unwrap() = params.get("code_challenge").unwrap().clone();
            let redirect_uri = params.get("redirect_uri").unwrap().clone();
            let state = params.get("state").unwrap().clone();

            // Simulate user's browser: probe `/favicon.ico` first, then hit `/callback?code=...&state=...`
            std::thread::spawn(move || {
                let cb_url = Url::parse(&redirect_uri).unwrap();
                let addr = format!("127.0.0.1:{}", cb_url.port().unwrap());
                if let Ok(mut s1) = std::net::TcpStream::connect(&addr) {
                    use std::io::{Read, Write};
                    let _ = s1.write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
                    let mut tmp = [0u8; 256];
                    let _ = s1.read(&mut tmp);
                }
                let mut s2 = std::net::TcpStream::connect(&addr).unwrap();
                use std::io::{Read, Write};
                let http_get = format!(
                    "GET /callback?code=mock-auth-code-99&state={state} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                );
                s2.write_all(http_get.as_bytes()).unwrap();
                let mut resp = String::new();
                let _ = s2.read_to_string(&mut resp);
                assert!(resp.contains("200 OK"));
            });
        })
        .unwrap();

        assert_eq!(result.access_token.expose(), "ya29.mock_access");
        assert_eq!(
            result.refresh_token.unwrap().expose(),
            "1//mock_refresh_forever"
        );
        assert_eq!(result.expires_in, Some(3599));
    }

    #[test]
    fn pkce_loopback_rejects_csrf_state_mismatch() {
        let mut req = OAuthPkceRequest::new(
            OAuthProvider::OneDrive,
            "onedrive-client-id",
            None,
        );
        req.preferred_port = 0;
        req.timeout = Duration::from_secs(5);

        let err = run_pkce_browser_login(req, Arc::new(AtomicBool::new(false)), |auth_url| {
            let parsed = Url::parse(auth_url).unwrap();
            let redirect_uri = parsed
                .query_pairs()
                .find(|(k, _)| k == "redirect_uri")
                .unwrap()
                .1
                .into_owned();
            std::thread::spawn(move || {
                let cb_url = Url::parse(&redirect_uri).unwrap();
                let addr = format!("127.0.0.1:{}", cb_url.port().unwrap());
                let mut s = std::net::TcpStream::connect(&addr).unwrap();
                use std::io::{Read, Write};
                let _ = s.write_all(
                    b"GET /callback?code=stolen&state=wrong_csrf_state HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                );
                let mut resp = String::new();
                let _ = s.read_to_string(&mut resp);
                assert!(resp.contains("400 Bad Request"));
            });
        })
        .unwrap_err();

        assert!(err.contains("CSRF state"));
    }

    #[test]
    fn pkce_dropbox_requests_only_individual_scopes_sets_offline_and_exchanges_without_client_secret(
    ) {
        let srv_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let captured_challenge = Arc::new(std::sync::Mutex::new(String::new()));
        let challenge_srv = captured_challenge.clone();

        let token_url = srv_rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();

            tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let header_end;
                    loop {
                        let n = sock.read(&mut buf).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&buf[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = pos + 4;
                            break;
                        }
                    }
                    let hdrs = String::from_utf8_lossy(&raw[..header_end]);
                    let cl: usize = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    let mut body = raw[header_end..].to_vec();
                    while body.len() < cl {
                        let n = sock.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&buf[..n]);
                    }
                    let form: HashMap<String, String> =
                        url::form_urlencoded::parse(&body[..cl]).into_owned().collect();

                    assert!(
                        !form.contains_key("client_secret"),
                        "Dropbox PKCE public client must omit client_secret"
                    );
                    assert_eq!(form.get("client_id").map(String::as_str), Some("dbx-app-key"));
                    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                    let expected_ch = challenge_srv.lock().unwrap().clone();
                    assert_eq!(pkce_s256_challenge(&verifier), expected_ch);

                    let json = r#"{"access_token":"sl.dbx_access","refresh_token":"dbx_refresh_forever","expires_in":14400}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                        json.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                }
            });

            format!("http://127.0.0.1:{port}/oauth2/token")
        });

        let mut req = OAuthPkceRequest::new(OAuthProvider::Dropbox, "dbx-app-key", None);
        req.preferred_port = 0;
        req.timeout = Duration::from_secs(10);
        req.token_endpoint_override = Some(token_url);

        let challenge_capture = captured_challenge.clone();
        let res = run_pkce_browser_login(req, Arc::new(AtomicBool::new(false)), move |auth_url| {
            let parsed = Url::parse(auth_url).unwrap();
            let params: HashMap<String, String> = parsed.query_pairs().into_owned().collect();
            let scope = params
                .get("scope")
                .expect("Dropbox auth URL must explicitly pass Individual Scopes");
            assert_eq!(scope, DROPBOX_INDIVIDUAL_SCOPES);
            for token in scope.split_whitespace() {
                assert!(
                    !token.contains("team")
                        && !token.starts_with("members.")
                        && token != "files.permanent_delete",
                    "Dropbox scope must never include Team Scopes: {token}"
                );
            }
            assert_eq!(
                params.get("token_access_type").map(String::as_str),
                Some("offline")
            );
            assert_eq!(params.get("code_challenge_method").map(String::as_str), Some("S256"));
            *challenge_capture.lock().unwrap() = params.get("code_challenge").unwrap().clone();

            let redirect_uri = params.get("redirect_uri").unwrap().clone();
            let state = params.get("state").unwrap().clone();
            std::thread::spawn(move || {
                let cb_url = Url::parse(&redirect_uri).unwrap();
                let addr = format!("127.0.0.1:{}", cb_url.port().unwrap());
                let mut s = std::net::TcpStream::connect(&addr).unwrap();
                use std::io::{Read, Write};
                let http_get = format!(
                    "GET /callback?code=dbx-code-77&state={state} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                );
                s.write_all(http_get.as_bytes()).unwrap();
                let mut resp = String::new();
                let _ = s.read_to_string(&mut resp);
                assert!(resp.contains("200 OK"));
            });
        })
        .unwrap();

        assert_eq!(res.access_token.expose(), "sl.dbx_access");
        assert_eq!(res.refresh_token.unwrap().expose(), "dbx_refresh_forever");
        assert_eq!(res.expires_in, Some(14400));
    }

    #[test]
    fn pkce_dropbox_invalid_scope_callback_returns_actionable_permissions_guidance() {
        let mut req = OAuthPkceRequest::new(OAuthProvider::Dropbox, "dbx-app-key", None);
        req.preferred_port = 0;
        req.timeout = Duration::from_secs(5);

        let err = run_pkce_browser_login(req, Arc::new(AtomicBool::new(false)), |auth_url| {
            let parsed = Url::parse(auth_url).unwrap();
            let redirect_uri = parsed
                .query_pairs()
                .find(|(k, _)| k == "redirect_uri")
                .unwrap()
                .1
                .into_owned();
            let state = parsed
                .query_pairs()
                .find(|(k, _)| k == "state")
                .unwrap()
                .1
                .into_owned();
            std::thread::spawn(move || {
                let cb_url = Url::parse(&redirect_uri).unwrap();
                let addr = format!("127.0.0.1:{}", cb_url.port().unwrap());
                let mut s = std::net::TcpStream::connect(&addr).unwrap();
                use std::io::{Read, Write};
                let http_get = format!(
                    "GET /callback?error=invalid_scope&error_description=scope+not+permitted&state={state} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"
                );
                let _ = s.write_all(http_get.as_bytes());
                let mut resp = String::new();
                let _ = s.read_to_string(&mut resp);
                assert!(resp.contains("400 Bad Request"));
                assert!(resp.contains("files.content.write"));
            });
        })
        .unwrap_err();

        assert!(err.contains("files.content.write"));
        assert!(err.contains("변경사항 저장"));
    }
}
