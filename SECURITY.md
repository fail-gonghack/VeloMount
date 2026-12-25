# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` (latest) | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in **VeloMount** or **`winfsp-dl`**, please **do not** open a public GitHub issue with exploit details.

Instead, report it privately via **GitHub Security Advisories** (**Security → Advisories → Report a vulnerability**) on this repository. Please include:
- A clear description of the vulnerability and affected protocol/component (`sftp`, `smb`, `ftp`, `tls`, `oauth`, `winfsp-dl`, `velomount-app`, etc.)
- Steps to reproduce or a minimal proof-of-concept
- Any suggested fix or mitigation if known

We aim to acknowledge reports promptly and coordinate a fix and disclosure once verified.

## Security Architecture & Non-Negotiable Guarantees

VeloMount is engineered with defense-in-depth for remote storage mounting on Windows:

1. **Memory Safety & FFI Isolation:**
   - The entire VFS and protocol engine (`crates/velomount-core`) and all examples enforce **`#![forbid(unsafe_code)]`**.
   - Every C FFI callback in `crates/winfsp-dl` and every Win32 `WndProc` in `crates/velomount-app` is wrapped in `std::panic::catch_unwind` to prevent undefined behavior across DLL boundaries.
2. **DLL Hijacking Protection:**
   - All runtime Windows DLL loads (`winfsp-x64.dll`, `dwmapi.dll`, `gdiplus.dll`) use `LoadLibraryExW` with `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32` (or `LOAD_LIBRARY_SEARCH_SYSTEM32`).
3. **Zero-Plaintext Credential Persistence:**
   - Passwords, SSH passphrases, inline PEM private keys, S3 secret keys, and OAuth2 tokens are held in memory using `zeroize`-backed `SecretString` and persisted to `%APPDATA%\VeloMount\profiles.json` **strictly as Windows DPAPI (`CryptProtectData`) ciphertext** bound to the current Windows user account.
4. **No Unverified Connections (`accept-all` Forbidden):**
   - **SSH/SFTP:** Built on `russh >= 0.67.1` + `ring` (patching `CVE-2023-48795` Terrapin, `RUSTSEC-2026-0494`, `RUSTSEC-2026-0495`, `RUSTSEC-2026-0153`, `RUSTSEC-2024-0450`, and `RUSTSEC-2023-0071`). Weak legacy algorithms (`SHA-1`, `AES-CBC`, `3DES`, `DSA`) and server-initiated reverse channels are disabled. Only `PinSha256`, `StrictKnownHosts`, and `TrustOnFirstUse` are permitted, and the verified host key SHA-256 fingerprint is pinned across all secondary Data TCP connections (**Anti-Split-MITM**).
   - **TLS (WebDAVS / S3 / FTPS / HTTPS Autoindex):** Built on `rustls 0.23` + `ring`. Supports `SystemRoots`, `TrustOnFirstUse` (`%APPDATA%\VeloMount\known_tls_certs`), and `PinSha256` with certificate signature verification — never blind certificate skip.
5. **Untrusted Remote Server Defenses:**
   - Malicious remote filenames (`..`, `\`, NTFS Alternate Data Streams such as `:Zone.Identifier`, and Windows reserved device names `CON`/`NUL`/`PRN`/`COM1`..`LPT9`) are filtered out before reaching Windows Explorer.
   - Oversized SFTP `SSH_FXP_DATA` replies are rejected immediately as transport violations.
   - FTP/FTPS ignores server-supplied `PASV`/`EPSV` IP addresses and forces data sockets to the control channel peer IP, blocking FTP Bounce / SSRF (`CVE-2020-8284`).
   - OAuth2 PKCE login enforces RFC 7636 `S256` code challenges and constant-time CSRF `state` verification on loopback `127.0.0.1`.
