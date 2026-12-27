# Security Policy

**English** | [한국어](./SECURITY.ko.md)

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

---

## Security Architecture & Non-Negotiable Guarantees

VeloMount is engineered with defense-in-depth for remote storage mounting on Windows:

### 1. Memory Safety & FFI Isolation
- The entire VFS and protocol engine (`crates/velomount-core`) and all examples enforce **`#![forbid(unsafe_code)]`**.
- Every C FFI callback in `crates/winfsp-dl` and every Win32 `WndProc` in `crates/velomount-app` is wrapped in `std::panic::catch_unwind` to prevent undefined behavior across DLL boundaries.

### 2. DLL Hijacking Protection
- All runtime Windows DLL loads (`winfsp-x64.dll`, `dwmapi.dll`, `gdiplus.dll`) use `LoadLibraryExW` with `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32` (or `LOAD_LIBRARY_SEARCH_SYSTEM32`).

### 3. Zero-Plaintext Credential Persistence
- Passwords, SSH passphrases, inline PEM private keys, S3 secret keys, and OAuth2 tokens are held in memory using `zeroize`-backed `SecretString` and persisted to `%APPDATA%\VeloMount\profiles.json` **strictly as Windows DPAPI (`CryptProtectData`) ciphertext** bound to the current Windows user account.
- Profile export (`Tools → Export Profiles`) runs through `sanitized_for_export`, stripping all secrets and tokens before writing JSON templates.

### 4. Interactive TLS Certificate Verification, WebPKI Downgrade Guard & SSH Host Keys (`accept-all` Forbidden)
- **SSH / SFTP:** Built on `russh >= 0.67.1` + `ring` (patching `CVE-2023-48795` Terrapin, `RUSTSEC-2026-0494`, `RUSTSEC-2026-0495`, `RUSTSEC-2026-0153`, `RUSTSEC-2024-0450`, and `RUSTSEC-2023-0071`). Weak legacy algorithms (`SHA-1`, `AES-CBC`, `3DES`, `DSA`) and server-initiated reverse channels are disabled. Only `PinSha256`, `StrictKnownHosts`, and `TrustOnFirstUse` are permitted, and the verified host key SHA-256 fingerprint is pinned across all secondary Data TCP connections (**Anti-Split-MITM**).
- **TLS (WebDAVS / Custom S3 / FTPS / HTTPS Autoindex):** Built on `rustls 0.23` + `ring` with full certificate signature verification — blind certificate skipping (`accept-all`) does not exist.
  - **Public WebPKI, Expiration Distinction & Downgrade Lock-In:** Connections signed by a trusted public CA (`SystemRoots`) succeed seamlessly and record a `WEBPKI` marker along with the last verified leaf digest in `%APPDATA%\VeloMount\known_tls_certs`. If a previously WebPKI-verified host ever presents a different self-signed or untrusted certificate (e.g., on rogue public Wi-Fi), VeloMount **unconditionally blocks** the connection with a fatal error dialog and **no Yes/No bypass option**. If the exact same previously verified public certificate simply expires (e.g., failed NAS Let's Encrypt renewal), VeloMount distinguishes it from a MITM downgrade and reports an explicit certificate expiration alert. Legitimate NAS resets can clear a host's trust record via **Edit Profile → Advanced Settings → Reset Trust** after an explicit warning confirmation.
  - **Zero Silent Trust for Self-Signed Certificates:** Before any credentials are transmitted, unverified certificates interrupt the TLS handshake and prompt the user with the SHA-256 fingerprint (`No` selected by default):
    - **Public Internet hosts** display a high-severity MITM / captive-portal warning.
    - **Private LAN / homelab hosts** (`RFC 1918`, loopback, link-local, `.local`, single-label hostnames) ask the user to confirm they are in a trusted environment (home/office) before pinning.
    - **Changed fingerprints** display the **Previously Saved** and **Current Server** SHA-256 fingerprints side by side.
  - **Safe Background Auto-Mount:** Unattended logon `auto_mount` sessions never auto-approve unpinned certificates and abort cleanly until interactively verified.
  - **Major Cloud Backends:** OneDrive, Dropbox, Google Drive, and standard AWS S3 endpoints strictly enforce `SystemRoots` (no self-signed TOFU fallback).

#### Live Windows 11 TLS Protection Verification

| 1. Public Untrusted Certificate (MITM Warning, Default = No) | 2. Changed Fingerprint (Old vs. New SHA-256 Comparison) |
| :---: | :---: |
| ![Public untrusted TLS warning](./docs/assets/tls-public-warning-en.png) | ![Changed TLS fingerprint warning](./docs/assets/tls-fingerprint-changed-en.png) |

| 3. WebPKI → Self-Signed Downgrade (Hard-Blocked, No Bypass) | 4. Private LAN / NAS First Connect (Trusted Environment Prompt) |
| :---: | :---: |
| ![WebPKI downgrade hard-blocked](./docs/assets/tls-webpki-downgrade-en.png) | ![Private LAN NAS TLS trust prompt](./docs/assets/tls-lan-prompt-en.png) |

### 5. Multi-User Windows Isolation (User-SID SDDL & Per-User UNC Namespace)
- Mounted virtual drives apply an explicit current-user security descriptor (`O:<UserSID>G:<UserSID>D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;<UserSID>)`), eliminating `Everyone (WD)` and `Authenticated Users (AU)` access so other local Windows accounts cannot read or write through your mounted credentials.
- WinFsp UNC prefixes are isolated per Windows user identity (`\\velo-<hash>\<share>`), preventing cross-user namespace collisions (`STATUS_OBJECT_NAME_COLLISION`) in Windows MUP.

### 6. Untrusted Remote Server & Data-Integrity Defenses
- **Malicious Filename Filtering:** Remote names containing `..`, `\`, NTFS Alternate Data Streams (`:Zone.Identifier`), control characters, or Windows reserved device names (`CON`/`NUL`/`PRN`/`COM1`..`LPT9`) are filtered before reaching Windows Explorer.
- **Unfiltered Empty-Directory Delete Guard:** Before executing recursive remote folder deletions (WebDAV `DELETE`, OneDrive Graph `DELETE`, Dropbox `delete_v2` including non-downloadable `.paper`/`.gdoc` items, and Google Drive), VeloMount checks the **raw, unfiltered** remote directory listing so hidden or Windows-incompatible files are never silently destroyed.
- **Truncated Upload Abort Guard:** If a local staged write fails (for example, hitting the staging quota or `DiskFull`), the staged file is marked tainted, reclaimed immediately, and blocked from uploading truncated partial data to the remote server.
- **Remote Lock Owner Sanitization:** Lock holder names read from shared `.velolock.*` files or WebDAV `<owner>` XML are stripped of control characters and Unicode BiDi spoofing overrides (`U+202A..U+202E`, `U+2066..U+2069`, `U+200E..U+200F`), whitespace-collapsed, and capped at 48 characters before being shown in tray notifications.
- **Transport & OAuth Guards:**
  - Oversized SFTP `SSH_FXP_DATA` replies are rejected immediately as transport violations.
  - FTP/FTPS ignores server-supplied `PASV`/`EPSV` IP addresses and forces data sockets to the control channel peer IP, blocking FTP Bounce / SSRF (`CVE-2020-8284`).
  - OAuth2 PKCE login enforces RFC 7636 `S256` code challenges and constant-time CSRF `state` verification on loopback `127.0.0.1`.

### 7. Current Scope & Planned Hardening
We disclose current architectural boundaries transparently:
- **Local Staging Directory & Durability:** Pending uploads for `StageAndUpload` backends (WebDAV, S3, FTP, OneDrive, Dropbox, Google Drive) are staged under `%LOCALAPPDATA%\VeloMount\staging\<profile-id>\active\` using zero-copy direct streaming (with automatic Copy-on-Write on concurrent writes, fixed-`Content-Length` WebDAV streaming `PUT`, and dynamic host-volume headroom protection keeping at least `4 GiB` free on the system drive instead of a fixed `2 GiB` cap). While uploads are in flight, VeloMount registers a Windows shutdown block (`ShutdownBlockReasonCreate` / `WM_QUERYENDSESSION`) to prevent data loss on logoff/shutdown, and any interrupted or failed uploads left behind after a crash or abrupt disconnect are safely quarantined with their original filenames and a `RECOVERY_INFO.txt` manifest into `%LOCALAPPDATA%\VeloMount\staging\<profile-id>\recovered-<timestamp>\` (clickable from the tray warning balloon). Automatic background re-upload from a persistent journal and staging file encryption (separate from optional L2 SSD read-cache `AES-256-GCM` encryption) are planned for the next milestone.
- **Case-Sensitive Remote Filenames:** On case-sensitive remote servers (Linux SFTP/NFS/WebDAV, S3), if two files in the same folder differ only by ASCII letter case (e.g. `Report.docx` and `report.docx`), Windows's case-insensitive Explorer view currently exposes only one entry; collision warnings and read-only protection are planned.
- **SMB Dialect Scope:** The built-in userspace SMB client supports SMB `2.0.2 / 2.1 / 3.0 / 3.0.2` with NTLMv2 and HMAC-SHA256 / AES-128-CMAC signing; SMB `3.1.1` transport encryption and Kerberos are not yet implemented.
