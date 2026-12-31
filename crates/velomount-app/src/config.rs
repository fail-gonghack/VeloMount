// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Profile configuration storage (`%APPDATA%\VeloMount\profiles.json`) with
//! Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) secret encryption.

use core::ffi::c_void;
use core::ptr;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use velomount_core::{DiskCacheMasterKey, DiskCachePreset, SecretString};

static PROFILE_ID_SEQ: AtomicU64 = AtomicU64::new(1);
static CONFIG_SAVE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_profile_id() -> String {
    let ts = velomount_core::winfsp_dl::now_filetime();
    let seq = PROFILE_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("prof-{ts}-{seq}")
}

use crate::win32_ui::{
    CryptProtectData, CryptUnprotectData, LocalFree, CRYPTPROTECT_UI_FORBIDDEN, DATA_BLOB,
};

const DPAPI_ENTROPY: &[u8] = b"VeloMount::DPAPI::Credential::v1";

/// Backend protocol choice for a drive profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProfileBackendKind {
    Sftp,
    Ftp,
    WebDav,
    Smb,
    Nfs,
    HttpDir,
    S3,
    GoogleDrive,
    OneDrive,
    Dropbox,
    LocalFolder,
}

fn default_true() -> bool {
    true
}

fn default_language() -> String {
    String::from(crate::i18n::LANG_AUTO)
}

fn default_s3_region() -> String {
    String::from("us-east-1")
}

fn default_ftp_port() -> u16 {
    21
}

fn default_smb_port() -> u16 {
    445
}

fn default_nfs_port() -> u16 {
    2049
}

fn default_uid_gid() -> u32 {
    1000
}

fn default_disk_cache_gib() -> u64 {
    16
}

fn default_disk_cache_min_free_gib() -> u64 {
    5
}

pub fn default_disk_cache_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("VeloMount")
        .join("DiskCache")
}

fn default_disk_cache_dir_string() -> String {
    default_disk_cache_dir().to_string_lossy().into_owned()
}

/// Persisted 3-tier L2 SSD cache admission preset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiskCachePresetKind {
    Performance,
    #[default]
    Balanced,
    Endurance,
}

impl From<DiskCachePresetKind> for DiskCachePreset {
    fn from(k: DiskCachePresetKind) -> Self {
        match k {
            DiskCachePresetKind::Performance => Self::Performance,
            DiskCachePresetKind::Balanced => Self::Balanced,
            DiskCachePresetKind::Endurance => Self::Endurance,
        }
    }
}

/// Global shared persistent L2 SSD block cache configuration (local NVMe or external SSD).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiskCacheAppConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_disk_cache_dir_string")]
    pub cache_dir: String,
    #[serde(default = "default_disk_cache_gib")]
    pub max_size_gib: u64,
    #[serde(default)]
    pub preset: DiskCachePresetKind,
    #[serde(default)]
    pub encrypt_blocks: bool,
    #[serde(default = "default_disk_cache_min_free_gib")]
    pub min_free_gib: u64,
    /// Hex-encoded Windows DPAPI ciphertext for the random 256-bit AEAD cache master key.
    #[serde(default)]
    pub encrypted_master_key_hex: String,
}

impl Default for DiskCacheAppConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cache_dir: default_disk_cache_dir_string(),
            max_size_gib: default_disk_cache_gib(),
            preset: DiskCachePresetKind::Balanced,
            encrypt_blocks: false,
            min_free_gib: default_disk_cache_min_free_gib(),
            encrypted_master_key_hex: String::new(),
        }
    }
}

impl DiskCacheAppConfig {
    /// Decrypts the DPAPI-protected 32-byte L2 cache master key, or generates and persists a fresh
    /// random key if none has been provisioned yet. Returns `(key, newly_generated)`.
    pub fn ensure_or_decrypt_master_key(&mut self) -> Result<(DiskCacheMasterKey, bool), String> {
        if !self.encrypted_master_key_hex.trim().is_empty() {
            let cipher = hex_decode(self.encrypted_master_key_hex.trim())?;
            let raw = dpapi_decrypt_raw(&cipher)?;
            if raw.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&raw);
                return Ok((DiskCacheMasterKey::from_bytes(arr), false));
            }
        }
        let fresh = DiskCacheMasterKey::generate_random().map_err(|e| e.to_string())?;
        let cipher = dpapi_encrypt(fresh.as_bytes())?;
        self.encrypted_master_key_hex = hex_encode(&cipher);
        Ok((fresh, true))
    }
}

/// TLS certificate verification mode for HTTPS / WebDAVS / FTPS / S3 / HTTP-Dir remotes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsTrustKind {
    /// OpenSSH `accept-new` style TOFU: trusts standard WebPKI roots, and for LAN self-signed
    /// certificates pins `SHA256:<base64>` in `%APPDATA%\VeloMount\known_tls_certs` on first connect.
    #[default]
    TrustOnFirstUse,
    /// Strict OS root CA store validation only (rejects self-signed LAN certificates).
    SystemRoots,
    /// Explicit pinned server leaf certificate SHA-256 fingerprint (`SHA256:<base64>` or hex).
    PinSha256,
}

/// FTP transport security mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum FtpSecurityKind {
    /// Explicit FTPS (`AUTH TLS` + `PROT P` on port 21, recommended).
    #[default]
    ExplicitTls,
    /// Implicit FTPS (immediate TLS on port 990).
    ImplicitTls,
    /// Unencrypted FTP (port 21, legacy LAN routers/devices only).
    Plain,
}

/// SFTP authentication mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SftpAuthKind {
    Password,
    PrivateKeyFile,
    /// Multi-line PEM / OpenSSH private key pasted directly and encrypted via Windows DPAPI.
    InlinePrivateKey,
}

/// SFTP host-key verification mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostKeyMode {
    /// OpenSSH `accept-new` style TOFU stored in `%APPDATA%\VeloMount\known_hosts`.
    TrustOnFirstUse,
    /// Strict `known_hosts` verification (rejects unknown hosts & changed keys).
    StrictKnownHosts,
    /// Explicit pinned `"SHA256:..."` fingerprint.
    PinSha256,
}

/// Upper bound for per-profile background auto-mount startup delay (5 minutes).
pub const MAX_AUTO_MOUNT_DELAY_SECS: u16 = 300;

/// Clamps `secs` into the safe `[0, MAX_AUTO_MOUNT_DELAY_SECS]` range.
pub const fn clamp_auto_mount_delay_secs(secs: u16) -> u16 {
    if secs > MAX_AUTO_MOUNT_DELAY_SECS {
        MAX_AUTO_MOUNT_DELAY_SECS
    } else {
        secs
    }
}

/// Windows WinFsp volume presentation mode for a mounted drive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriveMountMode {
    /// Network drive (`WinFsp.Net`, `DRIVE_REMOTE`) shown under Network Locations in Explorer.
    /// Recommended default: minimizes Explorer, Defender, and Search Indexer background probes.
    #[default]
    Network,
    /// Local fixed disk (`WinFsp.Disk`, `DRIVE_FIXED`) shown under Devices and Drives in Explorer.
    /// Improves compatibility with applications and tools that reject remote/network drives.
    LocalDisk,
}

/// Persisted remote drive profile.
///
/// Plaintext passwords/passphrases are NEVER serialized; only `encrypted_secret_hex`
/// encrypted under the current Windows user's DPAPI logon key is written to disk.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DriveProfile {
    pub id: String,
    pub name: String,
    pub backend_kind: ProfileBackendKind,
    /// `"*"` for automatic drive letter assignment, or `"X:"` .. `"Z:"`.
    pub drive_letter: String,
    /// Whether this drive mounts as a Network Drive (`WinFsp.Net`) or Local Disk (`WinFsp.Disk`).
    #[serde(default)]
    pub mount_mode: DriveMountMode,
    pub volume_label: String,
    pub auto_mount: bool,
    /// Optional startup delay in seconds before background auto-mount (`0` = immediate, `0..=300`).
    #[serde(default)]
    pub auto_mount_delay_secs: u16,
    /// Mount volume strictly read-only (`FSP_VOL_READ_ONLY_VOLUME` + `VeloVfsConfig::read_only`).
    #[serde(default)]
    pub read_only: bool,
    /// Enable multi-user collaborative file locking (WebDAV RFC 4918 LOCK + hidden lockfile fallback).
    #[serde(default)]
    pub file_lock_enabled: bool,

    // SFTP settings
    pub sftp_host: String,
    pub sftp_port: u16,
    pub sftp_user: String,
    pub sftp_auth_kind: SftpAuthKind,
    pub sftp_key_path: String,
    /// Hex-encoded Windows DPAPI ciphertext for an inline pasted SSH private key (PEM/OpenSSH).
    #[serde(default)]
    pub encrypted_inline_key_hex: String,
    /// Hex-encoded Windows DPAPI ciphertext for the password, private-key passphrase,
    /// S3 Secret Access Key, WebDAV password, or Cloud OAuth2 Access Token.
    pub encrypted_secret_hex: String,
    pub host_key_mode: HostKeyMode,
    pub host_key_value: String,
    pub remote_root: String,
    /// Low-spec remote SFTP server mode (`ChaCha20-Poly1305` priority + 1 Data TCP session + 2 MiB window).
    #[serde(default)]
    pub sftp_low_spec_server: bool,

    // WebDAV settings (Nextcloud, ownCloud, Synology/QNAP NAS)
    #[serde(default)]
    pub webdav_endpoint: String,
    #[serde(default)]
    pub webdav_user: String,
    #[serde(default = "default_true")]
    pub webdav_disable_depth_infinity: bool,

    // Shared LAN / HTTPS TLS certificate trust policy (WebDAVS, FTPS, S3, HTTP-Dir)
    #[serde(default)]
    pub tls_trust_mode: TlsTrustKind,
    #[serde(default)]
    pub tls_pin_sha256: String,

    // FTP / FTPS settings
    #[serde(default)]
    pub ftp_host: String,
    #[serde(default = "default_ftp_port")]
    pub ftp_port: u16,
    #[serde(default)]
    pub ftp_user: String,
    #[serde(default)]
    pub ftp_security: FtpSecurityKind,
    #[serde(default)]
    pub ftp_force_cp949: bool,

    // SMB2 / SMB3 user-space settings (supports custom non-445 ports & isolated accounts)
    #[serde(default)]
    pub smb_host: String,
    #[serde(default = "default_smb_port")]
    pub smb_port: u16,
    #[serde(default)]
    pub smb_share: String,
    #[serde(default)]
    pub smb_user: String,
    #[serde(default)]
    pub smb_domain: String,

    // NFS v3 user-space settings
    #[serde(default)]
    pub nfs_host: String,
    #[serde(default = "default_nfs_port")]
    pub nfs_port: u16,
    #[serde(default)]
    pub nfs_mount_port: u16,
    #[serde(default = "default_uid_gid")]
    pub nfs_uid: u32,
    #[serde(default = "default_uid_gid")]
    pub nfs_gid: u32,

    // HTTP / HTTPS Read-Only Autoindex Web Directory settings
    #[serde(default)]
    pub http_endpoint: String,
    #[serde(default)]
    pub http_user: String,

    // S3-compatible settings (AWS S3, Cloudflare R2, MinIO, Backblaze B2)
    #[serde(default)]
    pub s3_endpoint: String,
    #[serde(default)]
    pub s3_bucket: String,
    #[serde(default = "default_s3_region")]
    pub s3_region: String,
    #[serde(default)]
    pub s3_access_key_id: String,
    #[serde(default)]
    pub s3_virtual_host_style: bool,

    // Cloud Drive OAuth2 settings (Google Drive, Microsoft OneDrive, Dropbox)
    #[serde(default)]
    pub cloud_client_id: String,
    /// Optional Google Shared Drive ID (empty for My Drive).
    #[serde(default)]
    pub cloud_drive_id: String,
    /// Hex-encoded Windows DPAPI ciphertext for OAuth2 refresh_token.
    #[serde(default)]
    pub encrypted_oauth_refresh_token_hex: String,
    /// Hex-encoded Windows DPAPI ciphertext for OAuth2 client_secret.
    #[serde(default)]
    pub encrypted_oauth_client_secret_hex: String,

    // Local folder settings (for testing / local staged caching)
    pub local_backing_path: String,
    pub local_staged_mode: bool,

    // Cache & anti-freezing limits
    pub chunk_size_mib: usize,
    pub max_cache_mib: usize,
    pub max_concurrent_reads: usize,
    /// Opt this drive into the shared global L2 SSD block cache when enabled (default: `true`).
    #[serde(default = "default_true")]
    pub use_disk_cache: bool,
}

impl Default for DriveProfile {
    fn default() -> Self {
        let detected_key = default_ssh_key_path();
        let default_auth = if detected_key.is_empty() {
            SftpAuthKind::Password
        } else {
            SftpAuthKind::PrivateKeyFile
        };
        Self {
            id: next_profile_id(),
            name: String::from(crate::i18n::t("common.default_drive_name")),
            backend_kind: ProfileBackendKind::Sftp,
            drive_letter: String::from("*"),
            mount_mode: DriveMountMode::Network,
            volume_label: String::new(),
            auto_mount: false,
            auto_mount_delay_secs: 0,
            read_only: false,
            file_lock_enabled: false,
            sftp_host: String::new(),
            sftp_port: 22,
            sftp_user: String::new(),
            sftp_auth_kind: default_auth,
            sftp_key_path: detected_key,
            encrypted_inline_key_hex: String::new(),
            encrypted_secret_hex: String::new(),
            host_key_mode: HostKeyMode::TrustOnFirstUse,
            host_key_value: default_known_hosts_path().to_string_lossy().into_owned(),
            remote_root: String::from("/"),
            sftp_low_spec_server: false,
            webdav_endpoint: String::new(),
            webdav_user: String::new(),
            webdav_disable_depth_infinity: true,
            tls_trust_mode: TlsTrustKind::TrustOnFirstUse,
            tls_pin_sha256: String::new(),
            ftp_host: String::new(),
            ftp_port: default_ftp_port(),
            ftp_user: String::new(),
            ftp_security: FtpSecurityKind::ExplicitTls,
            ftp_force_cp949: false,
            smb_host: String::new(),
            smb_port: default_smb_port(),
            smb_share: String::new(),
            smb_user: String::new(),
            smb_domain: String::new(),
            nfs_host: String::new(),
            nfs_port: default_nfs_port(),
            nfs_mount_port: 0,
            nfs_uid: default_uid_gid(),
            nfs_gid: default_uid_gid(),
            http_endpoint: String::new(),
            http_user: String::new(),
            s3_endpoint: String::new(),
            s3_bucket: String::new(),
            s3_region: default_s3_region(),
            s3_access_key_id: String::new(),
            s3_virtual_host_style: false,
            cloud_client_id: String::new(),
            cloud_drive_id: String::new(),
            encrypted_oauth_refresh_token_hex: String::new(),
            encrypted_oauth_client_secret_hex: String::new(),
            local_backing_path: String::new(),
            local_staged_mode: false,
            chunk_size_mib: 4,
            max_cache_mib: 256,
            max_concurrent_reads: 8,
            use_disk_cache: true,
        }
    }
}

impl DriveProfile {
    /// Encrypts `plaintext` with Windows DPAPI and updates `encrypted_secret_hex`.
    pub fn set_secret_plaintext(&mut self, plaintext: &str) -> Result<(), String> {
        if plaintext.is_empty() {
            self.encrypted_secret_hex.clear();
            return Ok(());
        }
        let cipher = dpapi_encrypt(plaintext.as_bytes())?;
        self.encrypted_secret_hex = hex_encode(&cipher);
        Ok(())
    }

    /// Decrypts `encrypted_secret_hex` into a memory-zeroizing `SecretString`.
    pub fn decrypt_secret(&self) -> Result<Option<SecretString>, String> {
        if self.encrypted_secret_hex.trim().is_empty() {
            return Ok(None);
        }
        let bytes = hex_decode(self.encrypted_secret_hex.trim())?;
        dpapi_decrypt(&bytes).map(Some)
    }

    pub fn has_saved_secret(&self) -> bool {
        !self.encrypted_secret_hex.trim().is_empty()
    }

    /// Encrypts a pasted PEM / OpenSSH private key with Windows DPAPI.
    pub fn set_inline_key_plaintext(&mut self, pem: &str) -> Result<(), String> {
        let trimmed = pem.trim();
        if trimmed.is_empty() {
            self.encrypted_inline_key_hex.clear();
            return Ok(());
        }
        let cipher = dpapi_encrypt(trimmed.as_bytes())?;
        self.encrypted_inline_key_hex = hex_encode(&cipher);
        Ok(())
    }

    /// Decrypts `encrypted_inline_key_hex` into a memory-zeroizing `SecretString`.
    pub fn decrypt_inline_key(&self) -> Result<Option<SecretString>, String> {
        if self.encrypted_inline_key_hex.trim().is_empty() {
            return Ok(None);
        }
        let bytes = hex_decode(self.encrypted_inline_key_hex.trim())?;
        dpapi_decrypt(&bytes).map(Some)
    }

    pub fn has_saved_inline_key(&self) -> bool {
        !self.encrypted_inline_key_hex.trim().is_empty()
    }

    /// Encrypts an OAuth2 refresh token with Windows DPAPI.
    pub fn set_oauth_refresh_token_plaintext(&mut self, token: &str) -> Result<(), String> {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            self.encrypted_oauth_refresh_token_hex.clear();
            return Ok(());
        }
        let cipher = dpapi_encrypt(trimmed.as_bytes())?;
        self.encrypted_oauth_refresh_token_hex = hex_encode(&cipher);
        Ok(())
    }

    /// Decrypts `encrypted_oauth_refresh_token_hex` into a memory-zeroizing `SecretString`.
    pub fn decrypt_oauth_refresh_token(&self) -> Result<Option<SecretString>, String> {
        if self.encrypted_oauth_refresh_token_hex.trim().is_empty() {
            return Ok(None);
        }
        let bytes = hex_decode(self.encrypted_oauth_refresh_token_hex.trim())?;
        dpapi_decrypt(&bytes).map(Some)
    }

    pub fn has_saved_oauth_refresh_token(&self) -> bool {
        !self.encrypted_oauth_refresh_token_hex.trim().is_empty()
    }

    /// Encrypts an OAuth2 client secret with Windows DPAPI.
    pub fn set_oauth_client_secret_plaintext(&mut self, secret: &str) -> Result<(), String> {
        let trimmed = secret.trim();
        if trimmed.is_empty() {
            self.encrypted_oauth_client_secret_hex.clear();
            return Ok(());
        }
        let cipher = dpapi_encrypt(trimmed.as_bytes())?;
        self.encrypted_oauth_client_secret_hex = hex_encode(&cipher);
        Ok(())
    }

    /// Decrypts `encrypted_oauth_client_secret_hex` into a memory-zeroizing `SecretString`.
    pub fn decrypt_oauth_client_secret(&self) -> Result<Option<SecretString>, String> {
        if self.encrypted_oauth_client_secret_hex.trim().is_empty() {
            return Ok(None);
        }
        let bytes = hex_decode(self.encrypted_oauth_client_secret_hex.trim())?;
        dpapi_decrypt(&bytes).map(Some)
    }

    pub fn has_saved_oauth_client_secret(&self) -> bool {
        !self.encrypted_oauth_client_secret_hex.trim().is_empty()
    }

    /// Clones this profile with a fresh unique ID, localized copy suffix, and `"*"` auto drive letter
    /// while preserving all DPAPI-encrypted credentials and backend settings.
    pub fn duplicate_with_new_id(&self) -> Self {
        let mut copy = self.clone();
        copy.id = next_profile_id();
        copy.name = crate::i18n::tf("common.copy_suffix", &[("name", self.name.trim())]);
        copy.drive_letter = String::from("*");
        copy.auto_mount = false;
        copy
    }

    /// Produces a shareable template clone stripped of ALL DPAPI secrets, tokens, keys,
    /// and machine-specific paths so teams can safely exchange drive configurations via JSON.
    pub fn sanitized_for_export(&self) -> Self {
        let mut copy = self.clone();
        copy.id = String::new();
        copy.auto_mount = false;
        copy.auto_mount_delay_secs = clamp_auto_mount_delay_secs(copy.auto_mount_delay_secs);
        copy.encrypted_secret_hex.clear();
        copy.encrypted_inline_key_hex.clear();
        copy.encrypted_oauth_refresh_token_hex.clear();
        copy.encrypted_oauth_client_secret_hex.clear();
        copy.sftp_key_path.clear();
        copy.s3_access_key_id.clear();
        if copy.host_key_mode != HostKeyMode::PinSha256 {
            copy.host_key_value.clear();
        }
        copy
    }
}

pub const PROFILE_EXPORT_FORMAT: &str = "velomount-profiles-v1";

/// Shareable JSON envelope containing secret-free `DriveProfile` templates.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProfileExportBundle {
    pub format: String,
    pub profiles: Vec<DriveProfile>,
}

/// Exports `profiles` to a shareable JSON file with ALL credentials/secrets stripped.
pub fn export_profiles_to_json_file(profiles: &[DriveProfile], path: &Path) -> Result<usize, String> {
    let sanitized: Vec<DriveProfile> = profiles.iter().map(DriveProfile::sanitized_for_export).collect();
    let count = sanitized.len();
    let bundle = ProfileExportBundle {
        format: String::from(PROFILE_EXPORT_FORMAT),
        profiles: sanitized,
    };
    let json = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
    fs::write(path, json).map_err(|e| e.to_string())?;
    Ok(count)
}

/// Imports drive profile templates from a JSON file (`ProfileExportBundle`, `Vec<DriveProfile>`,
/// or single `DriveProfile`), assigning fresh IDs and scrubbing any foreign DPAPI blobs.
pub fn import_profiles_from_json_file(path: &Path) -> Result<Vec<DriveProfile>, String> {
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut parsed: Vec<DriveProfile> =
        if let Ok(bundle) = serde_json::from_str::<ProfileExportBundle>(&raw) {
            bundle.profiles
        } else if let Ok(list) = serde_json::from_str::<Vec<DriveProfile>>(&raw) {
            list
        } else if let Ok(single) = serde_json::from_str::<DriveProfile>(&raw) {
            vec![single]
        } else {
            return Err(String::from("unrecognized VeloMount profile JSON format"));
        };

    for p in &mut parsed {
        // Defense-in-depth: never accept DPAPI blobs or local key paths from an external file.
        let mut clean = p.sanitized_for_export();
        clean.id = next_profile_id();
        if clean.name.trim().is_empty() {
            clean.name = String::from(crate::i18n::t("common.default_drive_name"));
        }
        *p = clean;
    }
    Ok(parsed)
}

/// Three-level Windows notification preference shown as a traffic-light tri-state toggle
/// (`Off` = muted, `ErrorsOnly` = warnings/errors only, `All` = include mount info notices).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationMode {
    Off,
    ErrorsOnly,
    All,
}

impl NotificationMode {
    pub const fn as_index(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::ErrorsOnly => 1,
            Self::All => 2,
        }
    }

    pub const fn from_index(idx: u8) -> Self {
        match idx {
            0 => Self::Off,
            1 => Self::ErrorsOnly,
            _ => Self::All,
        }
    }

    pub const fn cycle_next(self) -> Self {
        match self {
            Self::Off => Self::ErrorsOnly,
            Self::ErrorsOnly => Self::All,
            Self::All => Self::Off,
        }
    }

    pub const fn allows_info(self) -> bool {
        matches!(self, Self::All)
    }

    pub const fn allows_warning_or_error(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// Default client height (in 96-DPI logical pixels) for the main Dashboard/Settings window.
pub const DEFAULT_SETTINGS_WINDOW_HEIGHT_LOGICAL: i32 = 608;

/// Upper safety clamp for persisted main window logical client height.
pub const MAX_SETTINGS_WINDOW_HEIGHT_LOGICAL: i32 = 4096;

/// Sanitizes a persisted main window logical client height.
/// Values at or below the default (`608`) normalize to `None` so default-sized windows omit the
/// field cleanly and avoid unnecessary disk writes.
pub const fn sanitize_settings_window_height(height: Option<i32>) -> Option<i32> {
    match height {
        Some(h) if h > DEFAULT_SETTINGS_WINDOW_HEIGHT_LOGICAL => {
            if h > MAX_SETTINGS_WINDOW_HEIGHT_LOGICAL {
                Some(MAX_SETTINGS_WINDOW_HEIGHT_LOGICAL)
            } else {
                Some(h)
            }
        }
        _ => None,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub profiles: Vec<DriveProfile>,
    /// Legacy boolean flag kept synchronized with `notification_mode` for backward compatibility.
    #[serde(default = "default_true")]
    pub notifications_enabled: bool,
    /// Granular 3-level notification mode (`off` / `errors_only` / `all`).
    /// When absent in older `profiles.json` files, falls back to `notifications_enabled`.
    #[serde(default)]
    pub notification_mode: Option<NotificationMode>,
    /// UI language preference (`"auto"` to follow Windows UI language, or `"en"`, `"ko"`, ...).
    #[serde(default = "default_language")]
    pub language: String,
    /// Optional human-friendly display name shown to teammates when holding shared file locks
    /// (empty falls back to `USERNAME@COMPUTERNAME`).
    #[serde(default)]
    pub lock_owner_name: String,
    /// Global shared L2 persistent SSD block cache pool settings.
    #[serde(default)]
    pub disk_cache: DiskCacheAppConfig,
    /// Remembered main Dashboard/Settings window client height in 96-DPI logical pixels
    /// (`None` uses `DEFAULT_SETTINGS_WINDOW_HEIGHT_LOGICAL`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_window_height_logical: Option<i32>,
}

impl AppConfig {
    /// Returns the effective 3-level notification mode, migrating older `profiles.json` files
    /// that only persisted `notifications_enabled: bool`.
    pub fn effective_notification_mode(&self) -> NotificationMode {
        if let Some(mode) = self.notification_mode {
            mode
        } else if self.notifications_enabled {
            NotificationMode::All
        } else {
            NotificationMode::Off
        }
    }

    /// Updates both `notification_mode` and legacy `notifications_enabled` atomically.
    pub fn set_notification_mode(&mut self, mode: NotificationMode) {
        self.notification_mode = Some(mode);
        self.notifications_enabled = mode != NotificationMode::Off;
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            profiles: Vec::new(),
            notifications_enabled: true,
            notification_mode: Some(NotificationMode::ErrorsOnly),
            language: default_language(),
            lock_owner_name: String::new(),
            disk_cache: DiskCacheAppConfig::default(),
            settings_window_height_logical: None,
        }
    }
}

impl AppConfig {
    pub fn load_default() -> Self {
        let p = default_config_path();
        Self::load_from(&p).unwrap_or_default()
    }

    pub fn load_from(path: &Path) -> Result<Self, String> {
        if !path.is_file() {
            return Ok(Self::default());
        }
        let txt = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let mut cfg: Self = serde_json::from_str(&txt).map_err(|e| e.to_string())?;
        for p in &mut cfg.profiles {
            p.auto_mount_delay_secs = clamp_auto_mount_delay_secs(p.auto_mount_delay_secs);
        }
        cfg.settings_window_height_logical =
            sanitize_settings_window_height(cfg.settings_window_height_logical);
        Ok(cfg)
    }

    #[allow(dead_code)]
    pub fn save_default(&self) -> Result<(), String> {
        let p = default_config_path();
        self.save_to(&p)
    }

    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        let json = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;

        // Write to a unique sibling temp file, fsync to disk, and atomically rename into place
        // so sudden power loss or crash during save never truncates `profiles.json`.
        let pid = std::process::id();
        let seq = CONFIG_SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
        let base_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("profiles.json");
        let tmp_name = format!("{base_name}.tmp.{pid}.{seq}");
        let tmp_path = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
            _ => PathBuf::from(tmp_name),
        };

        let write_result = (|| -> Result<(), String> {
            let mut file = File::create(&tmp_path).map_err(|e| e.to_string())?;
            file.write_all(json.as_bytes()).map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
            drop(file);
            fs::rename(&tmp_path, path).map_err(|e| e.to_string())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }
}

pub fn app_data_dir() -> PathBuf {
    std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("VeloMount")
}

pub fn default_config_path() -> PathBuf {
    app_data_dir().join("profiles.json")
}

pub fn default_known_hosts_path() -> PathBuf {
    app_data_dir().join("known_hosts")
}

pub fn default_known_tls_certs_path() -> PathBuf {
    app_data_dir().join("known_tls_certs")
}

pub fn local_app_data_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(app_data_dir)
        .join("VeloMount")
}

/// Returns a deterministic, persistent per-profile staging root under
/// `%LOCALAPPDATA%\VeloMount\staging\<safe_profile_id>` so interrupted uploads from a
/// crash or power loss can be detected and safely quarantined on the next mount.
pub fn profile_staging_dir(profile_id: &str) -> PathBuf {
    let safe_id: String = profile_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect();
    let folder = if safe_id.is_empty() {
        String::from("default")
    } else {
        safe_id
    };
    local_app_data_dir().join("staging").join(folder)
}

fn default_ssh_key_path() -> String {
    if let Some(home) = std::env::var_os("USERPROFILE") {
        let ssh_dir = PathBuf::from(&home).join(".ssh");
        for candidate in ["id_ed25519", "id_ecdsa", "id_rsa"] {
            let p = ssh_dir.join(candidate);
            if p.is_file() {
                return p.to_string_lossy().into_owned();
            }
        }
    }
    String::new()
}

// ─── Windows DPAPI Encryption & Zeroizing Decryption ─────────────────────────

pub fn dpapi_encrypt(plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let in_blob = DATA_BLOB {
        cb_data: plaintext.len() as u32,
        pb_data: plaintext.as_ptr() as *mut u8,
    };
    let entropy_blob = DATA_BLOB {
        cb_data: DPAPI_ENTROPY.len() as u32,
        pb_data: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut out_blob = DATA_BLOB {
        cb_data: 0,
        pb_data: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            ptr::null(),
            &entropy_blob,
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pb_data.is_null() {
        return Err(String::from("Windows DPAPI CryptProtectData failed"));
    }

    let result = unsafe {
        core::slice::from_raw_parts(out_blob.pb_data as *const u8, out_blob.cb_data as usize)
            .to_vec()
    };
    unsafe {
        LocalFree(out_blob.pb_data as *mut c_void);
    }
    Ok(result)
}

pub fn dpapi_decrypt_raw(ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    let in_blob = DATA_BLOB {
        cb_data: ciphertext.len() as u32,
        pb_data: ciphertext.as_ptr() as *mut u8,
    };
    let entropy_blob = DATA_BLOB {
        cb_data: DPAPI_ENTROPY.len() as u32,
        pb_data: DPAPI_ENTROPY.as_ptr() as *mut u8,
    };
    let mut out_blob = DATA_BLOB {
        cb_data: 0,
        pb_data: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            &entropy_blob,
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pb_data.is_null() {
        return Err(String::from("Windows DPAPI CryptUnprotectData failed"));
    }

    let len = out_blob.cb_data as usize;
    let slice = unsafe { core::slice::from_raw_parts_mut(out_blob.pb_data, len) };
    let out = slice.to_vec();

    // Volatile zero-fill the Win32 LocalAlloc plaintext buffer BEFORE calling LocalFree!
    for byte in slice.iter_mut() {
        unsafe {
            ptr::write_volatile(byte, 0);
        }
    }
    unsafe {
        LocalFree(out_blob.pb_data as *mut c_void);
    }

    Ok(out)
}

pub fn dpapi_decrypt(ciphertext: &[u8]) -> Result<SecretString, String> {
    let mut raw = dpapi_decrypt_raw(ciphertext)?;
    let utf8_res = core::str::from_utf8(&raw).map(SecretString::new);
    for byte in raw.iter_mut() {
        unsafe {
            ptr::write_volatile(byte, 0);
        }
    }
    utf8_res.map_err(|_| String::from("decrypted DPAPI secret is not valid UTF-8"))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err(String::from("invalid odd-length hex secret"));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.as_chunks::<2>().0 {
        let hi = from_hex_nibble(pair[0]).ok_or_else(|| String::from("invalid hex digit"))?;
        let lo = from_hex_nibble(pair[1]).ok_or_else(|| String::from("invalid hex digit"))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

const fn from_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_encrypts_secret_and_never_persists_plaintext_in_json() {
        let mut prof = DriveProfile {
            name: String::from("Prod SFTP"),
            ..DriveProfile::default()
        };
        prof.set_secret_plaintext("TopSecret!Sftp#2026").unwrap();

        assert!(!prof.encrypted_secret_hex.is_empty());
        assert!(!prof.encrypted_secret_hex.contains("TopSecret"));

        let cfg = AppConfig {
            profiles: vec![prof],
            notifications_enabled: true,
            ..AppConfig::default()
        };
        let tmp_json = std::env::temp_dir().join(format!(
            "velomount_dpapi_test_{}.json",
            velomount_core::winfsp_dl::now_filetime()
        ));
        cfg.save_to(&tmp_json).unwrap();

        let disk_raw = fs::read_to_string(&tmp_json).unwrap();
        assert!(
            !disk_raw.contains("TopSecret"),
            "plaintext password must NEVER appear on disk"
        );

        let loaded = AppConfig::load_from(&tmp_json).unwrap();
        let dec = loaded.profiles[0].decrypt_secret().unwrap().unwrap();
        assert_eq!(dec.expose(), "TopSecret!Sftp#2026");

        // Verify OAuth2 tokens DPAPI roundtrip & zero-plaintext + profile duplication
        let mut gdrive = DriveProfile {
            name: String::from("내 구글 드라이브"),
            backend_kind: ProfileBackendKind::GoogleDrive,
            drive_letter: String::from("G:"),
            ..DriveProfile::default()
        };
        gdrive.set_secret_plaintext("ya29.access_secret_val").unwrap();
        gdrive
            .set_oauth_refresh_token_plaintext("1//refresh_secret_val")
            .unwrap();
        gdrive
            .set_oauth_client_secret_plaintext("GOCSPX-client_secret_val")
            .unwrap();

        let _ui_guard = crate::i18n::test_ui_locale_lock();
        let prev_lang = crate::i18n::current_preference();
        crate::i18n::set_language_preference("ko");
        let dup = gdrive.duplicate_with_new_id();
        assert_ne!(dup.id, gdrive.id);
        assert_eq!(dup.name, "내 구글 드라이브 (복사본)");
        crate::i18n::set_language_preference("en");
        let dup_en = gdrive.duplicate_with_new_id();
        assert_eq!(dup_en.name, "내 구글 드라이브 (Copy)");
        crate::i18n::set_language_preference(&prev_lang);
        assert_eq!(dup.drive_letter, "*");
        assert_eq!(
            dup.decrypt_oauth_refresh_token().unwrap().unwrap().expose(),
            "1//refresh_secret_val"
        );
        assert_eq!(
            dup.decrypt_oauth_client_secret().unwrap().unwrap().expose(),
            "GOCSPX-client_secret_val"
        );

        let gjson = serde_json::to_string(&dup).unwrap();
        assert!(!gjson.contains("access_secret_val"));
        assert!(!gjson.contains("refresh_secret_val"));
        assert!(!gjson.contains("client_secret_val"));

        // Verify backward compatibility when legacy JSON omits `read_only`
        let legacy_json = r#"{
            "profiles": [{
                "id": "legacy-1",
                "name": "Legacy SFTP",
                "backend_kind": "Sftp",
                "drive_letter": "*",
                "volume_label": "VeloDrive",
                "auto_mount": false,
                "sftp_host": "example.com",
                "sftp_port": 22,
                "sftp_user": "alice",
                "sftp_auth_kind": "Password",
                "sftp_key_path": "",
                "encrypted_secret_hex": "",
                "host_key_mode": "TrustOnFirstUse",
                "host_key_value": "",
                "remote_root": "/",
                "local_backing_path": "",
                "local_staged_mode": false,
                "chunk_size_mib": 4,
                "max_cache_mib": 256,
                "max_concurrent_reads": 8
            }]
        }"#;
        let legacy_cfg: AppConfig = serde_json::from_str(legacy_json).unwrap();
        assert!(!legacy_cfg.profiles[0].read_only);
        assert!(legacy_cfg.profiles[0].use_disk_cache);
        assert!(legacy_cfg.lock_owner_name.is_empty());
        assert!(!legacy_cfg.disk_cache.enabled);

        // Verify L2 SSD cache master key DPAPI provisioning & roundtrip
        let mut dc_cfg = DiskCacheAppConfig {
            enabled: true,
            encrypt_blocks: true,
            ..DiskCacheAppConfig::default()
        };
        let (k1, gen1) = dc_cfg.ensure_or_decrypt_master_key().unwrap();
        assert!(gen1);
        assert!(!dc_cfg.encrypted_master_key_hex.is_empty());
        let (k2, gen2) = dc_cfg.ensure_or_decrypt_master_key().unwrap();
        assert!(!gen2);
        assert_eq!(k1.as_bytes(), k2.as_bytes());

        // Verify shareable JSON export strips ALL secrets/keys and imports cleanly
        let export_path = std::env::temp_dir().join(format!(
            "velomount_export_test_{}.json",
            velomount_core::winfsp_dl::now_filetime()
        ));
        let mut sftp_p = DriveProfile {
            name: String::from("Team WebDAV"),
            backend_kind: ProfileBackendKind::WebDav,
            webdav_endpoint: String::from("https://nas.local:5006/dav"),
            webdav_user: String::from("team"),
            file_lock_enabled: true,
            auto_mount: true,
            s3_access_key_id: String::from("AKIA_SHOULD_STRIP"),
            sftp_key_path: String::from(r"C:\Users\secretuser\.ssh\id_ed25519"),
            ..DriveProfile::default()
        };
        sftp_p.set_secret_plaintext("SuperSecretTeamPass").unwrap();
        sftp_p
            .set_inline_key_plaintext("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----")
            .unwrap();

        let n = export_profiles_to_json_file(&[sftp_p.clone(), gdrive.clone()], &export_path)
            .unwrap();
        assert_eq!(n, 2);
        let exported_raw = fs::read_to_string(&export_path).unwrap();
        assert!(exported_raw.contains(PROFILE_EXPORT_FORMAT));
        assert!(!exported_raw.contains("SuperSecretTeamPass"));
        assert!(!exported_raw.contains(&sftp_p.encrypted_secret_hex));
        assert!(!exported_raw.contains(&sftp_p.encrypted_inline_key_hex));
        assert!(!exported_raw.contains(&gdrive.encrypted_oauth_refresh_token_hex));
        assert!(!exported_raw.contains(&gdrive.encrypted_oauth_client_secret_hex));
        assert!(!exported_raw.contains("AKIA_SHOULD_STRIP"));
        assert!(!exported_raw.contains("secretuser"));

        let imported = import_profiles_from_json_file(&export_path).unwrap();
        assert_eq!(imported.len(), 2);
        assert_eq!(imported[0].name, "Team WebDAV");
        assert_eq!(imported[0].webdav_endpoint, "https://nas.local:5006/dav");
        assert!(imported[0].file_lock_enabled);
        assert!(!imported[0].auto_mount);
        assert!(imported[0].encrypted_secret_hex.is_empty());
        assert!(!imported[0].id.is_empty());
        assert_ne!(imported[0].id, sftp_p.id);

        let _ = fs::remove_file(&export_path);
        let _ = fs::remove_file(&tmp_json);
    }

    #[test]
    fn notification_mode_defaults_migrates_legacy_json_and_cycles() {
        // 1. Fresh default starts in recommended ErrorsOnly (middle amber state)
        let fresh = AppConfig::default();
        assert_eq!(fresh.effective_notification_mode(), NotificationMode::ErrorsOnly);
        assert!(fresh.notifications_enabled);

        // 2. Legacy JSON without `notification_mode` respects `notifications_enabled`
        let leg_off: AppConfig =
            serde_json::from_str(r#"{"profiles":[],"notifications_enabled":false}"#).unwrap();
        assert_eq!(leg_off.effective_notification_mode(), NotificationMode::Off);

        let leg_on: AppConfig =
            serde_json::from_str(r#"{"profiles":[],"notifications_enabled":true}"#).unwrap();
        assert_eq!(leg_on.effective_notification_mode(), NotificationMode::All);

        // 3. Explicit `notification_mode` round-trips and keeps legacy flag synced
        let mut cfg = AppConfig::default();
        cfg.set_notification_mode(NotificationMode::Off);
        assert!(!cfg.notifications_enabled);
        let round: AppConfig =
            serde_json::from_str(&serde_json::to_string(&cfg).unwrap()).unwrap();
        assert_eq!(round.effective_notification_mode(), NotificationMode::Off);

        // 4. Full 3-state traffic-light cycle and index mapping
        assert_eq!(NotificationMode::Off.as_index(), 0);
        assert_eq!(NotificationMode::ErrorsOnly.as_index(), 1);
        assert_eq!(NotificationMode::All.as_index(), 2);
        assert_eq!(NotificationMode::Off.cycle_next(), NotificationMode::ErrorsOnly);
        assert_eq!(NotificationMode::ErrorsOnly.cycle_next(), NotificationMode::All);
        assert_eq!(NotificationMode::All.cycle_next(), NotificationMode::Off);
    }

    #[test]
    fn auto_mount_delay_defaults_clamps_and_roundtrips_legacy_json() {
        // 1. Default profile starts with 0s delay
        let def = DriveProfile::default();
        assert_eq!(def.auto_mount_delay_secs, 0);

        // 2. Legacy JSON without `auto_mount_delay_secs` loads cleanly as 0
        let tmp = std::env::temp_dir().join(format!(
            "velomount_delay_legacy_{}.json",
            velomount_core::winfsp_dl::now_filetime()
        ));
        let mut seed_cfg = AppConfig::default();
        seed_cfg.profiles.push(DriveProfile {
            id: String::from("p-legacy"),
            name: String::from("Legacy"),
            backend_kind: ProfileBackendKind::WebDav,
            auto_mount: true,
            auto_mount_delay_secs: 25,
            ..DriveProfile::default()
        });
        let mut val = serde_json::to_value(&seed_cfg).unwrap();
        val["profiles"][0]
            .as_object_mut()
            .unwrap()
            .remove("auto_mount_delay_secs");
        fs::write(&tmp, serde_json::to_string_pretty(&val).unwrap()).unwrap();
        let loaded = AppConfig::load_from(&tmp).unwrap();
        assert_eq!(loaded.profiles[0].auto_mount_delay_secs, 0);

        // 3. Oversized JSON delay clamps to MAX_AUTO_MOUNT_DELAY_SECS (300s)
        let mut cfg = loaded;
        cfg.profiles[0].auto_mount_delay_secs = 9999;
        cfg.save_to(&tmp).unwrap();
        let clamped = AppConfig::load_from(&tmp).unwrap();
        assert_eq!(
            clamped.profiles[0].auto_mount_delay_secs,
            MAX_AUTO_MOUNT_DELAY_SECS
        );

        // 4. Normal value round-trips intact
        let mut cfg2 = clamped;
        cfg2.profiles[0].auto_mount_delay_secs = 15;
        cfg2.save_to(&tmp).unwrap();
        let round = AppConfig::load_from(&tmp).unwrap();
        assert_eq!(round.profiles[0].auto_mount_delay_secs, 15);

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn save_to_atomically_replaces_existing_file_without_leaving_temp_files() {
        let dir = std::env::temp_dir().join(format!(
            "velomount_atomic_cfg_{}",
            velomount_core::winfsp_dl::now_filetime()
        ));
        let _ = fs::remove_dir_all(&dir);
        let cfg_path = dir.join("profiles.json");

        let mut cfg = AppConfig::default();
        cfg.profiles.push(DriveProfile {
            id: String::from("p1"),
            name: String::from("First"),
            ..DriveProfile::default()
        });
        cfg.save_to(&cfg_path).unwrap();

        cfg.profiles[0].name = String::from("Updated Atomically");
        cfg.save_to(&cfg_path).unwrap();

        let loaded = AppConfig::load_from(&cfg_path).unwrap();
        assert_eq!(loaded.profiles.len(), 1);
        assert_eq!(loaded.profiles[0].name, "Updated Atomically");

        let leftover_tmps: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "atomic save must not leave behind sibling temp files"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_window_height_config_sanitizes_and_round_trips() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_win_h_{}.json",
            velomount_core::winfsp_dl::now_filetime()
        ));

        // 1. Default config omits `settings_window_height_logical` from serialized JSON
        let fresh = AppConfig::default();
        assert_eq!(fresh.settings_window_height_logical, None);
        fresh.save_to(&tmp).unwrap();
        let raw_default = fs::read_to_string(&tmp).unwrap();
        assert!(
            !raw_default.contains("settings_window_height_logical"),
            "default height must be omitted via skip_serializing_if"
        );

        // 2. Legacy JSON without the field loads cleanly as None
        let legacy: AppConfig = serde_json::from_str(r#"{"profiles":[]}"#).unwrap();
        assert_eq!(legacy.settings_window_height_logical, None);

        // 3. Valid enlarged logical height persists & round-trips intact
        let enlarged = AppConfig {
            settings_window_height_logical: Some(720),
            ..AppConfig::default()
        };
        enlarged.save_to(&tmp).unwrap();
        let loaded = AppConfig::load_from(&tmp).unwrap();
        assert_eq!(loaded.settings_window_height_logical, Some(720));

        // 4. Values <= default (608) or negative sanitize to None; extreme values clamp to MAX
        for invalid in [None, Some(-100), Some(0), Some(400), Some(DEFAULT_SETTINGS_WINDOW_HEIGHT_LOGICAL)] {
            assert_eq!(sanitize_settings_window_height(invalid), None);
        }
        assert_eq!(
            sanitize_settings_window_height(Some(99_999)),
            Some(MAX_SETTINGS_WINDOW_HEIGHT_LOGICAL)
        );

        let extreme = AppConfig {
            settings_window_height_logical: Some(99_999),
            ..AppConfig::default()
        };
        extreme.save_to(&tmp).unwrap();
        let clamped = AppConfig::load_from(&tmp).unwrap();
        assert_eq!(
            clamped.settings_window_height_logical,
            Some(MAX_SETTINGS_WINDOW_HEIGHT_LOGICAL)
        );

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn mount_mode_defaults_to_network_for_legacy_profiles_and_round_trips_local_disk() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_mount_mode_{}.json",
            velomount_core::winfsp_dl::now_filetime()
        ));

        let mut prof = DriveProfile::default();
        assert_eq!(prof.mount_mode, DriveMountMode::Network);

        // Strip `mount_mode` to verify legacy profiles.json deserializes cleanly as Network
        let mut val = serde_json::to_value(&prof).unwrap();
        val.as_object_mut().unwrap().remove("mount_mode");
        let legacy: DriveProfile = serde_json::from_value(val).unwrap();
        assert_eq!(legacy.mount_mode, DriveMountMode::Network);

        // Persist LocalDisk and verify full round-trip
        prof.mount_mode = DriveMountMode::LocalDisk;
        let cfg = AppConfig {
            profiles: vec![prof],
            ..AppConfig::default()
        };
        cfg.save_to(&tmp).unwrap();
        let reloaded = AppConfig::load_from(&tmp).unwrap();
        assert_eq!(reloaded.profiles[0].mount_mode, DriveMountMode::LocalDisk);

        let _ = fs::remove_file(&tmp);
    }
}
