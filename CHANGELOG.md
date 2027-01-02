# Changelog / 변경 이력

All notable changes to **VeloMount** are documented in this file.
VeloMount의 버전별 주요 성능 개선, 기능 추가 및 버그 수정 내역을 정리합니다.

---

## [v0.1.11] - 2027-01-02

### Added / 주요 기능 추가
- **Japanese (`ja` / `日本語`) & Traditional Chinese (`zh-TW` / `繁體中文`) UI, Lazy Locale Loading & 5-Language READMEs:**
  - Expanded built-in UI localization from 3 to **5 languages** (`English`, `한국어`, `日本語`, `简体中文`, `繁體中文`) with complete 625-key catalogs (`ja.json`, `zh-TW.json`), 100% key/placeholder parity, and zero-clipping GDI layout verification across every window and all 11 protocol panels.
  - Extended automatic Windows `LANGID` detection for Japanese (`ja-JP`) and Traditional Chinese (`zh-TW` / `zh-HK` / `zh-MO` / `zh-Hant`) alongside native ClearType font probing (`Yu Gothic UI` for `ja`, `Microsoft JhengHei UI` for `zh-TW`).
  - Switched `i18n.rs` to per-locale lazy JSON parsing (`OnceLock` per language) so unused language catalogs consume zero heap memory while idling in the system tray (`~2.4 MiB` verified resident Working Set).
  - Added localized `README.ja.md`, `README.zh-CN.md`, and `README.zh-TW.md` with unified 5-language top navigation, conditional Japanese/Chinese Inno Setup installer localization, and portable ZIP bundling.
- **일본어 (`ja` / `日本語`) · 중국어 번체 (`zh-TW` / `繁體中文`) UI 추가, 다국어 지연 로딩 & 5개 언어 README 완비:**
  - 내장 UI 지원 언어를 기존 3종에서 **5개 언어**(`English`, `한국어`, `日本語`, `简体中文`, `繁體中文`)로 확장했습니다(`ja.json`, `zh-TW.json` 625키 전체 번역, 키/플레이스홀더 100% 일치 및 전 화면 픽셀 클리핑 0건 검증).
  - 일본어(`ja-JP`) 및 대만·홍콩·마카오 번체(`zh-TW`/`zh-HK`/`zh-MO`/`zh-Hant`) Windows `LANGID` 자동 감지와 로캘별 네이티브 ClearType 폰트(`Yu Gothic UI`, `Microsoft JhengHei UI`) 실시간 전환을 적용했습니다.
  - `i18n.rs`를 로캘별 지연 로딩(`OnceLock`) 구조로 개선해 사용하지 않는 언어 파일이 트레이 상주 메모리를 차지하지 않도록 최적화했습니다(창 종료 후 상주 메모리 **`2.4 MiB`** 실측).
  - `README.ja.md`, `README.zh-CN.md`, `README.zh-TW.md` 3종을 신규 작성하고 5개 언어 상단 스위처, Inno Setup 일본어/중국어 인스톨러 조건부 번역 및 포터블 ZIP 번들을 일괄 정비했습니다.

### Bug Fixes / 버그 수정
- **WebDAV Streaming Upload Integrity, SFTP Flush-to-Read Serialization, ETag/Ghost-File & L2 Cache Reliability (7 Core Fixes):**
  - **WebDAV Streaming `PUT` (`> 256 KiB`):** Replaced Windows `File::try_clone()` + `stream_position()` (which could race with `ReadFile` via non-atomic `SetFilePointerEx` and silently rewind/duplicate 4 KiB) with a single-owner 64 KiB `ProgressFileStream` and lock-free `AtomicU64` progress tracking, plus keep-alive drop retry and authoritative post-`PUT` `stat` refresh.
  - **SFTP Write-Close Concurrency:** Kept per-path mutexes registered in `write_handles` until `close_clean()` commits all buffered/pipelined writes so concurrent readers (e.g., Windows Defender scans) serialize instead of caching partial remote bytes.
  - **WebDAV Weak ETag & Staging Ghost-File Defense:** Stopped sending Weak ETags (`W/"..."`) in `If-Match` headers (eliminating RFC 7232 `412` false-conflict storms), normalized Weak-to-Strong ETag promotion in preflight checks, and made `discard()` wait for in-flight uploads to prevent ghost file resurrection and stale-generation overwrites.
  - **WebDAV RFC 4918 Lock Handling:** Retried `Overwrite: T` `MOVE` / `DELETE` once without `If:` on stale self-lock `412` responses (while strictly preserving peer `423 Locked` protection) and cleared stale replaced-destination locks on rename.
  - **L2 SSD Block Cache & VFS Freshness:** Normalized Weak ETag prefixes in `compute_block_key()` to preserve remount hit rates, and added surgical per-path `invalidate_path()` on writes, renames, and deletes to prevent same-second same-size stale reads.
  - **Cloud `read_at` EOF Contract:** Clamped read ranges to live `stat` size on OpenDAL short-range errors to uphold `StorageBackend` EOF guarantees.
- **WebDAV 대용량 스트리밍 무결성, SFTP 플러시 동시성, ETag/유령 파일 & L2 캐시 핵심 버그 7건 수정:**
  - **WebDAV 스트리밍 `PUT`(`> 256 KiB`):** Windows에서 `File::try_clone()` + `stream_position()`이 `ReadFile`과 경합해 4 KiB가 되감기·중복되던 문제를 단일 소유 64 KiB `ProgressFileStream` + `AtomicU64`로 근본 수정하고 keep-alive 끊김 재시도 및 업로드 직후 `stat` 갱신을 보강했습니다.
  - **SFTP 쓰기 종료 시 동시 읽기 보호:** `close_clean()`이 모든 파이프라인 쓰기를 완료할 때까지 경로 락을 유지해 Windows Defender 등의 동시 읽기가 불완전한 데이터를 캐시하지 않도록 수정했습니다.
  - **WebDAV Weak ETag 오탐 충돌 & 유령 파일 부활 방지:** `If-Match`에 Weak ETag(`W/"..."`)를 전송하지 않고, `discard()`가 진행 중 업로드를 대기하도록 보강해 삭제한 파일이 되살아나거나 구버전으로 덮어씌워지는 현상을 차단했습니다.
  - **WebDAV RFC 4918 잠금 복구 & L2 SSD 캐시 정합성:** 만료된 자기 잠금 `412` 시 `Overwrite: T` `MOVE`/`DELETE` 1회 자동 재시도(타인 잠금 `423` 유지), L2 캐시 Weak ETag 키 정규화 및 쓰기·리네임·삭제 시 경로별 즉시 무효화(`invalidate_path`), 클라우드 `read_at` EOF 클램핑을 적용했습니다.

---

## [v0.1.10] - 2026-12-31

### Added / 주요 기능 추가
- **Per-Profile Mount Mode — Network Drive (`WinFsp.Net`) vs. Local Disk (`WinFsp.Disk`) ([#8](https://github.com/fail-gonghack/VeloMount/issues/8)):**
  - Added a per-profile **Mount Mode** selector right beside the drive letter in Drive Settings (`Network Drive` default vs. `Local Disk`, with hover explanation tooltip and a `[Local Disk]` badge on Dashboard cards), maintaining 100% backward compatibility with existing `profiles.json` files (`#[serde(default)]`).
  - **Local Disk Mode (`WinFsp.Disk`):** Mounts directly as a fixed local drive (`GetDriveTypeW == DRIVE_FIXED`) under Windows Explorer *"Devices and drives"* without requiring Administrator/UAC privileges — improving compatibility with apps, indexers, and tools that reject `DRIVE_REMOTE` network drives. Preserves custom protocol brand drive icons (`DriveIconGuard`), displays native single-line volume labels via `GetVolumeInfo` (skipping `MountPoints2`), assigns a deterministic unique 32-bit volume serial number per profile (`MountOptions::with_volume_serial_number`) so multiple concurrent local disks never collide, extends negative shell-probe caching (`$RECYCLE.BIN`, `System Volume Information`, `RECYCLER`, `Recycled`), and blocks root creation/moves into Windows OS recycle/system directories (`VeloVfsConfig::block_windows_system_dirs`) so remote clouds and NAS volumes are never polluted with hidden local Recycle Bin folders.
- **Simplified Chinese (`zh-CN` / `简体中文`) UI Localization & Locale-Aware Native Win11 Fonts ([#8](https://github.com/fail-gonghack/VeloMount/issues/8)):**
  - Added a complete Simplified Chinese translation (`crates/velomount-app/locales/zh-CN.json`, 625 keys with 100% key/placeholder parity and pixel-verified zero-clipping layout tests across every window and backend).
  - Automatically detects Simplified Chinese Windows (`LANG_CHINESE` + `SUBLANG_CHINESE_SIMPLIFIED` / `SUBLANG_CHINESE_SINGAPORE`) via `GetUserDefaultUILanguage()`, while preserving English fallback for Traditional Chinese (`zh-TW` / `zh-HK` / `zh-MO`) and allowing instant in-app switching (`Auto / English / 한국어 / 简体中文`).
  - **Locale-Aware Native UI Typeface & Live Font Switching:** Replaced hardcoded `Malgun Gothic` font creation with runtime `GetGlyphIndicesW` font probing (`Microsoft YaHei UI` for `zh-CN`, `Malgun Gothic` for `ko`, `Segoe UI` for `en`), automatically rebuilding `FluentFonts` and updating child Win32 `EDIT` controls across all open windows on live language switch without restarting.
- **프로필별 마운트 방식 선택 — 네트워크 드라이브(`WinFsp.Net`) / 로컬 디스크(`WinFsp.Disk`) ([#8](https://github.com/fail-gonghack/VeloMount/issues/8)):**
  - 드라이브 설정 화면의 드라이브 문자 바로 옆에 **마운트 방식** 드롭다운(`네트워크 드라이브` 기본값 / `로컬 디스크`, 호버 안내 툴팁 및 대시보드 `[로컬 디스크]` 표시)을 추가했습니다. 기존 `profiles.json`과 100% 하위 호환됩니다.
  - **로컬 디스크 모드(`WinFsp.Disk`):** 관리자(UAC) 권한 없이도 탐색기 *장치 및 드라이브*에 고정 디스크(`DRIVE_FIXED`)로 마운트되어 네트워크 드라이브를 거부하는 앱·도구 호환성을 높입니다. 프로토콜별 드라이브 아이콘 유지, `GetVolumeInfo` 기반 깔끔한 볼륨 이름 표시(`MountPoints2` 생략), 프로필별 결정적 고유 볼륨 시리얼 번호 부여, 로컬 디스크 OS 프로브(`$RECYCLE.BIN`, `System Volume Information`, `RECYCLER`, `Recycled`) 네거티브 캐시 및 원격 클라우드/NAS 오염 방지를 위한 시스템 폴더 생성·이동 차단을 함께 적용했습니다.
- **중국어 간체 (`zh-CN` / `简体中文`) UI 번역 및 로캘별 네이티브 Win11 폰트 자동 적용 ([#8](https://github.com/fail-gonghack/VeloMount/issues/8)):**
  - 전체 625개 키의 중국어 간체 UI 번역(`crates/velomount-app/locales/zh-CN.json`)을 추가하고, 모든 키·플레이스홀더 일치 및 전 화면 픽셀 단위 텍스트 클리핑 0건 검증을 완료했습니다.
  - 중국어 간체 Windows(`zh-CN` / `zh-SG`)를 자동 감지하며(번체 `zh-TW`/`zh-HK`/`zh-MO`는 영어 기본 폴백), 대시보드 하단에서 재시작 없이 즉시 언어를 전환할 수 있습니다.
  - 기존 `"Malgun Gothic"` 고정 폰트를 `GetGlyphIndicesW` 기반 로캘별 네이티브 Win11 폰트 자동 선택(`zh-CN` → `Microsoft YaHei UI`, `ko` → `Malgun Gothic`, `en` → `Segoe UI`)으로 개선하고, 실시간 언어 전환 시 열려 있는 모든 창과 입력칸 폰트를 즉시 교체하도록 고도화했습니다.

---

## [v0.1.9] - 2026-12-31

### Bug Fixes / 버그 수정
- **Fixed Folder Rename & Move Failing on All WebDAV / WebDAVS Servers and Google Drive ([#8](https://github.com/fail-gonghack/VeloMount/issues/8)):**
  - **Direct RFC 4918 WebDAV `MOVE` (`WebDavDavClient::move_resource`):** Routed all WebDAV file and directory renames/moves directly through `WebDavDavClient` in a single round-trip (replacing OpenDAL `Operator::rename`, which rejected trailing-slash directory paths with `ErrorKind::IsADirectory` before sending any HTTP request). Collection `MOVE` first attempts canonical RFC 4918 trailing-slash URIs (`/old/` → `Destination: .../new/`, required by Nginx and strict Apache setups) and automatically falls back once to slashless URIs (`/old` → `Destination: .../new`) for custom Spring/Tomcat WebDAV servers that reject trailing slashes. Also added RFC 3986 percent-encoding for `[` `]` `^` `|` path characters required by Tomcat/Spring Boot and preserved `Overwrite: T/F`, case-only renames, lock `If` tokens, and RFC 7616 Digest retries.
  - **WebDAV Collection `PROPFIND` Fallback (`CloudBackend::stat_async`):** Added fallback to trailing-slash `PROPFIND /dir/` when slashless `PROPFIND /dir` receives a non-auth/non-timeout HTTP error (such as HTTP `400 Bad Request` on Digest `301` redirect URI mismatch or strict collection servers), eliminating `STATUS_UNSUCCESSFUL` (Win32 error 31 / *"A device attached to the system is not functioning"*) errors during folder renames.
  - **Google Drive Folder Rename & Case-Only Directory Cache Coherence:** Passed slashless keys to `GdriveBackend::rename` so folder renames succeed via Google Drive API v3 `PATCH` without tripping OpenDAL's `EntryMode::FILE` facade guard, and invalidated cached descendants on case-only directory renames (`MetadataCache::on_renamed_with_meta`) for case-sensitive remote servers.
  - **Regression Coverage:** Added unit tests for strict trailing-slash and slashless Spring/Tomcat WebDAV servers, CJK/bracket folder names, Google Drive folder rename, and case-only directory cache invalidation, plus live WinFsp folder-rename E2E verification across `cloud_mount --self-test` and all 10 protocols in `lan_testbed_suite`.
- **WebDAV / WebDAVS 전체 서버 및 Google Drive 폴더 이름 변경·이동 실패 수정 ([#8](https://github.com/fail-gonghack/VeloMount/issues/8)):**
  - **WebDAV 직결 RFC 4918 `MOVE` 통합 (`WebDavDavClient::move_resource`):** OpenDAL `Operator::rename`이 트레일링 `/` 폴더 경로를 HTTP 전송 전에 `IsADirectory`로 차단하던 문제를 근본 해결해, 모든 WebDAV 파일·폴더 리네임을 `WebDavDavClient` 1-RTT 직접 `MOVE`로 통합했습니다. 폴더 `MOVE`는 Nginx/표준 RFC 4918용 트레일링 `/` URI를 우선 전송한 뒤, 트레일링 `/`를 거부하는 커스텀 Spring/Tomcat 계열 WebDAV 서버에서는 슬래시 없는 URI로 1회 자동 폴백하며, Tomcat/Spring 호환용 `[` `]` `^` `|` 퍼센트 인코딩, `Overwrite: T/F`, 대소문자 전용 리네임, Lock `If` 토큰, RFC 7616 Digest 재시도를 일괄 지원합니다.
  - **WebDAV 디렉터리 `PROPFIND` 폴백 보강 (`CloudBackend::stat_async`):** Digest 인증 `301` 리다이렉트 `uri` 불일치(`HTTP 400`)나 슬래시 없는 디렉터리 `PROPFIND`를 거부하는 서버에서 `STATUS_UNSUCCESSFUL`(Win32 오류 31 / *"시스템에 부착된 장치가 작동하지 않습니다"*)을 반환하던 문제를 수정해 `PROPFIND /dir/`로 안전 폴백하도록 개선했습니다.
  - **Google Drive 폴더 리네임 및 대소문자 전용 폴더 캐시 정합성 수정:** Google Drive 폴더 리네임 시 OpenDAL 파일 경로 검증에 걸리지 않도록 슬래시 없는 키로 `PATCH`를 수행하게 수정하고, 대소문자만 바꾸는 폴더 이름 변경 시 하위 캐시 항목을 정리해 대소문자 구분 서버와의 경로 불일치를 방지했습니다.

---

## [v0.1.8] - 2026-12-30

### Added / 주요 기능 추가
- **Per-Profile Startup Auto-Connect Delay & Silent Smart Boot Retry (`3s → 6s → 12s`) ([#7](https://github.com/fail-gonghack/VeloMount/issues/7)):**
  - Added a per-profile `auto_mount_delay_secs` (`0–300s`, default `0s`) setting across all 11 protocols, exposed as an inline Fluent dropdown chip (`Now` / `5s` / `10s` / `15s` / `30s` / `60s` / `Custom...`) next to the **Auto-connect on startup** toggle (visible only when enabled, adding `0 px` height).
  - Startup background auto-connect now automatically retries transient readiness errors (`Io` / `Timeout` — e.g. `MEGAcmd`, VPN, or Wi-Fi still starting) along a **`3s → 6s → 12s`** backoff schedule while **never** retrying auth, TLS, config, or not-found errors (`fail2ban`-safe) and emitting **zero** tray notifications during wait/retry attempts (at most **1** error notification only if all retries fail).
  - Displays live `Waiting` countdowns in Dashboard & Tray menus with 1-click **Connect Now** (immediately skips wait) and **Cancel Auto-Connect Wait**, plus instant `< 1 ms` wake-up on shutdown/delete/edit via `Condvar` (zero idle tray refresh overhead when the window is closed).
- **Local `MEGAcmd` Real Capacity Reporting for Loopback WebDAV Mounts ([#6](https://github.com/fail-gonghack/VeloMount/issues/6)):**
  - Automatically reports exact MEGA total and free space in both Windows File Explorer ("This PC") and the VeloMount Dashboard when mounting a local `MEGAcmd` WebDAV endpoint (`127.0.0.1` / `localhost` / `[::1]`) — with zero child-process spawning, zero credential re-entry, zero `unsafe` code, and zero added external crates.
  - Preserves strict RFC 4331 WebDAV quota precedence, verifies exact normalized URL matching against active `MEGAcmd` WebDAV locations over the local Windows Named Pipe before querying byte-exact `df` usage, uses 180s caching + 45s negative caching + Singleflight Stale-While-Revalidate (`2.3 MiB` resident tray RAM unchanged), and cleanly falls back to `1.00 PB` when `MEGAcmd` is stopped or accessed remotely.
  - Also displays detected volume capacity inside the pre-mount **Test Connection** dialog for WebDAV (including local MEGA) and Google Drive profiles, and documents the behavior in `docs/cloud-drive-setup*.md`.
- **Tri-State Notification Toggle ([#4](https://github.com/fail-gonghack/VeloMount/issues/4)), Unified 12 Brand Drive Icons ([#5](https://github.com/fail-gonghack/VeloMount/issues/5)) & Custom Explorer Drive Labels (`MountPoints2`):**
  - Added a 3-state notification toggle (`All` / `Errors Only` / `Off`), unified 12 crisp brand drive icons (including automatic MEGA icon detection) across Dashboard, protocol popup menus, and File Explorer, plus a custom Explorer drive label field (`MountPoints2`) and unified sub-window captions/titlebar polish.
- **프로필별 시작 시 자동 연결 지연 및 무알림 스마트 부팅 재시도 (`3초 → 6초 → 12초`) ([#7](https://github.com/fail-gonghack/VeloMount/issues/7)):**
  - 11개 전체 프로토콜에서 사용할 수 있는 프로필별 시작 자동 연결 지연(`auto_mount_delay_secs`, `0~300초`, 기본 `0초`)을 추가했습니다. 설정 창의 `시작 시 자동 연결` 토글을 켠 경우에만 바로 옆에 인라인 드롭다운(`즉시` / `5초` / `10초` / `15초` / `30초` / `60초` / `직접 입력...`)이 나타나며 창 세로 높이는 전혀 늘어나지 않습니다.
  - 부팅 시 백그라운드 자동 연결이 `MEGAcmd`·VPN·Wi-Fi 미준비 같은 일시적 네트워크/타임아웃 오류(`Io`/`Timeout`)를 만나면 **`3초 → 6초 → 12초`** 간격으로 조용히 자동 재시도합니다. 인증 실패·TLS 거부·경로 오류 등 비일시 오류는 재시도하지 않으며(`fail2ban` 안전), 중간 재시도 중에는 트레이 알림을 전혀 울리지 않고 모든 재시도가 끝내 실패한 경우에만 단 **1회** 알립니다.
  - 대시보드와 트레이 메뉴에서 남은 대기/재시도 카운트다운 표시, **지금 바로 연결**(대기 즉시 건너뛰기), **자동 연결 대기 취소**를 지원하며, 창이 닫혀 있을 때는 불필요한 트레이 갱신 없이 `Condvar`로 대기하다가 종료·삭제 시 `< 1 ms` 만에 즉시 깨어납니다.
- **로컬 `MEGAcmd` WebDAV 실제 MEGA 용량 자동 표시 ([#6](https://github.com/fail-gonghack/VeloMount/issues/6)):**
  - 로컬 `MEGAcmd` WebDAV(`127.0.0.1` / `localhost` / `[::1]`) 마운트 시 외부 프로그램 실행·비밀번호 재입력·`unsafe`·외부 크레이트 추가 없이 로컬 Windows Named Pipe로 현재 서비스 중인 URL 일치 여부를 검증한 뒤 바이트 단위 실제 MEGA 총 용량·여유 공간을 Windows 탐색기('내 PC')와 VeloMount 대시보드, 그리고 `[연결 테스트]` 창에 자동 표시합니다.
  - 표준 RFC 4331 WebDAV 용량 속성을 항상 최우선 채택하며, 180초 캐시 + 45초 네거티브 캐시 + Singleflight Stale-While-Revalidate로 탐색기 지연과 상주 메모리 증가를 차단(`2.3 MiB` 유지)하고 원격 호스트 `MEGAcmd` 또는 미실행 시 `1.00 PB`로 안전 폴백합니다.
- **3단계 알림 토글 ([#4](https://github.com/fail-gonghack/VeloMount/issues/4)), 12종 브랜드 드라이브 아이콘 통합 ([#5](https://github.com/fail-gonghack/VeloMount/issues/5)) 및 탐색기 드라이브 이름 설정 (`MountPoints2`):**
  - 트레이 알림 3단계(`전체` / `오류만` / `끄기`), 대시보드·프로토콜 팝업·탐색기 전반의 12종 브랜드 아이콘 통합(MEGA 자동 감지 포함), 탐색기 표시 이름(볼륨 레이블) 입력칸 및 편집/서브 창 타이틀바 UI 정돈을 적용했습니다.

### Bug Fixes / 버그 수정
- **Zero-Tradeoff Reliability, Concurrency & Protocol Bug Fixes Across VFS, 11 Backends & Win32 GUI:**
  - **VFS, L2 SSD Cache & Staging:** Held `manifest_lock` across `save_manifest_unlocked()` with atomic temp-file rename (removing pre-rename delete), gated L2 `read_block` degradation on slot ownership during concurrent clear/shrink, eliminated same-`file_id` delete-and-recreate collisions and `open_handles` TOCTOU races during staged uploads, prevented stale-generation prefetch/L2 fingerprint poisoning, and preserved fresh remote metadata on `DirectRandomWrite` `flush`.
  - **Protocol Backends (`WebDAV`, `FTP/FTPS`, `SMB 2/3`, `NFSv3`, `HTTP/HTTPS Autoindex`):** Guarded case-only renames on case-insensitive WebDAV/FTP servers against self-deletion; verified `RNFR` before removing overwrite targets on FTP; persisted `MLSD`/`EPSV` capability flags across FTP reconnects and recycled desynced early-EOF control sockets; switched SMB `create_file` to `FILE_CREATE`, removed premature short-read break, closed matching retained handles on delete/rename, and mapped `STATUS_SHARING_VIOLATION` to `Locked`; added `NFSv3` `ESTALE` re-lookup retry, live `LOOKUP` non-overwrite rename check, `GUARDED` create, and `PROC_UNAVAIL` preservation; added RFC 9110 combined multi-challenge `WWW-Authenticate` Digest parsing and shared `DigestAuthState` + timeout wiring for `HttpDirBackend`.
  - **Win32 App Reliability & Dark Mode:** Made `profiles.json` writes crash-safe via fsynced sibling temp file + atomic rename; propagated `WM_QUIT` and cleaned `GWLP_USERDATA`/`DestroyWindow` across all modal dialogs and popups; handled `WM_CTLCOLORSTATIC` and live `WM_SETTINGCHANGE` child-`EDIT` invalidation in Dark Mode; skipped idle 1 Hz repaints in the SSD Cache window; and released `MountManager::inner` before slow volume-space / force-unlock RPCs while serving fresh (`< 30s`) cached volume reports immediately.
- **Zero-Tradeoff Performance Optimizations (`velomount-core`, `winfsp-dl`, `velomount-app`):**
  - Switched `MetadataCache` directory child tracking to `BTreeSet` (removing $O(N^2)$ directory diffing and per-create re-sorts), made shell-probe/app-lock checks zero-allocation, added single-`stat` `resolve_open_canonical` for open-handle TTL refresh, combined `ChunkCache` generation + L1 probe under one lock, and avoided redundant `read_directory` re-sorting when no staged entries were merged.
  - Added direct UTF-16 encoding into `DirInfoBuf::write_entry_str` (`winfsp-dl`), unified WebDAV's OpenDAL & `WebDavDavClient` HTTP connection pool/TLS/Digest state (skipping redundant `OPTIONS` before Basic-Auth uploads), added 1-RTT `HEAD`/redirect probing in `HttpDirBackend`, eliminated intermediate SMB read/write payload copies, halved peak OneDrive/Dropbox chunked upload buffer copies, reused GDI+ brush/pen/path objects + stack UTF-16 buffers + thread-local scratch DC in `FluentCanvas`, and cached WinFsp installation detection on `SettingsState`.
- **Fixed Opening Files Larger Than `256 KiB` on `MEGAcmd` and Other Case-Sensitive HTTP/1.1 WebDAV Servers:**
  - Enabled canonical Title-Case HTTP/1.1 request headers (`http1_title_case_headers()`) so servers that perform case-sensitive header lookups (such as `MEGAcmd`'s `MegaHTTPServer`, which ignored lowercase `range:` and returned `200 OK` full files) properly honor `Range:` partial reads (`206 Partial Content`) across all file sizes and random seeks.
  - Replaced loose substring checks for `"423"`/`"412"`/`"locked"` in `map_opendal_err` with strict HTTP status-code matching so files whose byte size contains `423`/`412` (or whose name contains `locked`) are never misreported as `SHARING_VIOLATION` ("file in use by another process").
- **VFS·캐시·11종 프로토콜·Win32 앱 무트레이드오프 버그 수정 및 성능 최적화:**
  - **VFS · L2 SSD 캐시 · 스테이징:** 매니페스트 저장 락 유지 및 원자적 교체, 동시 캐시 정리/축소 중 L2 오탐 강등 방지, 업로드 중 동일 `file_id` 삭제·재생성 충돌 및 `open_handles` 경합 수정, 구세대 프리페치·L2 지문 오염 차단, `DirectRandomWrite` 플러시 시 최신 원격 메타 보존을 적용했습니다.
  - **프로토콜 백엔드 (`WebDAV`, `FTP/FTPS`, `SMB`, `NFSv3`, `HTTP 자동인덱스`):** 대소문자 무구분 서버에서 대소문자만 바꾸는 리네임 자가 삭제 방지, FTP `RNFR` 선검증·`MLSD`/`EPSV` 폴백 영속화·조기 EOF 소켓 재활용, SMB `FILE_CREATE`·조기 short-read 중단 제거·보유 핸들 정리·`STATUS_SHARING_VIOLATION` 매핑, NFSv3 `ESTALE` 재시도·`GUARDED` 생성·`PROC_UNAVAIL` 연결 유지, RFC 9110 복합 `WWW-Authenticate` Digest 파싱 및 `HttpDirBackend` 타임아웃·공유 Digest 상태 연동을 적용했습니다.
  - **Win32 앱 안정성 및 다크모드:** `profiles.json` `fsync` + 원자적 임시파일 교체, 모든 모달·팝업 창의 `WM_QUIT` 재전파 및 `GWLP_USERDATA` 정리, 다크모드 비활성 `EDIT`(`WM_CTLCOLORSTATIC`)·테마 전환 즉시 재도색, SSD 캐시 창 유휴 1초 리페인트 제거, `MountManager` 락 비점유 용량 조회·강제 잠금 해제를 적용했습니다.
  - **핫패스 성능 개선:** `MetadataCache` `BTreeSet` 전환($O(N^2)$ 차집합 제거)·열린 핸들 단일 `stat` 갱신(`resolve_open_canonical`), `winfsp-dl` `DirInfoBuf::write_entry_str` 직기록, WebDAV 단일 HTTP 커넥션 풀·TLS/Digest 공유(Basic 서버 불필요 `OPTIONS` 제거), HTTP 디렉터리 1-RTT `HEAD` 탐색, SMB 읽기/쓰기 중간 버퍼 복사 제거, OneDrive/Dropbox 청크 업로드 피크 복사량 절반 절감, `FluentCanvas` GDI+ 브러시·펜·패스 재사용 및 스택 UTF-16·스레드 로컬 스크래치 DC·WinFsp 설치 확인 캐싱을 적용했습니다.
- **`MEGAcmd` 등 대소문자 구분 HTTP/1.1 WebDAV 서버에서 `256 KiB` 초과 파일 열기 실패 및 상태코드 오탐 수정:**
  - HTTP/1.1 요청 헤더를 표준 Title-Case(`Range:`, `Depth:`, `Destination:`, `Content-Length:` 등)로 전송(`http1_title_case_headers()`)하도록 수정하여, 소문자 `range:` 헤더를 무시하고 `200 OK` 전체 파일을 반환하던 `MEGAcmd` 내장 WebDAV 서버에서도 모든 크기의 파일 열기와 대용량 랜덤 시크가 정상 동작하도록 해결했습니다.
  - OpenDAL 오류 매핑(`map_opendal_err`)에서 `"423"`/`"412"`/`"locked"` 단순 부분 문자열 검사를 엄격한 HTTP 상태코드 매칭으로 교체해, 파일 크기나 이름에 해당 문자열이 포함된 경우 일반 읽기 오류가 `"다른 프로세스가 사용 중"`(`SHARING_VIOLATION`)으로 오표시되던 버그를 수정했습니다.

---

## [v0.1.7] - 2026-12-28

### Added / 주요 기능 추가
- **Inline Dashboard Volume Capacity Bar Graph & Volume Detail Modal:**
  - Displays live volume usage directly inside mounted Dashboard drive cards (sleek horizontal progress bar for single-volume drives; up to 10 vertical color-coded capsule bars for multi-volume NAS setups) with zero UI-thread network I/O and no idle polling that would wake sleeping NAS disks (`2.3 MiB` resident tray memory after window close).
  - Hovering individual bars highlights the exact volume in real time with a multi-line Fluent tooltip; clicking opens the full per-volume detail dialog listing every shared folder residing on each physical volume.
- **Multi-Protocol Volume Capacity Engine (`SFTP`, `WebDAV`, `NFSv3`, `Google Drive`, `OneDrive`, `Dropbox`, `SMB 2/3`):**
  - **Multi-Volume Discovery & 3-Tier Deduplication (`SFTP`, `WebDAV` RFC 4331, `NFSv3` `crossmnt`):** Automatically discovers sub-mounted NAS storage volumes under `/` (excluding small OS root partitions such as `/dev/md0` and read-only mounts) and collapses separate shared folders sharing the same physical volume (including Btrfs subvolumes and `eCryptfs` encrypted shared folders whose `fs_id` differs per share, plus OpenZFS shared pools) using `fs_id` + live raw block/inode fingerprint matching without double-counting capacity or falsely merging empty/full identical-model drives.
  - **0-Byte Pre-Allocation `STATUS_DISK_FULL` Blocking (`SFTP`, `NFSv3`):** Checks per-target-volume free space on `set_file_size` before transmitting payload bytes so copying oversized files into a full volume fails immediately.
  - **WebDAV RFC 4331 & Google Drive Quotas + Cache Refresh Wiring:** Added single-round-trip WebDAV `PROPFIND Depth: 1` (`DAV:quota-available-bytes` / `DAV:quota-used-bytes`, with automatic `Depth: 0` fallback and unlimited `-3` handling), Google Drive `about?fields=storageQuota` (auto-refreshing OAuth2 token, skipping Shared Drives and unlimited accounts), SMB 2/3 30s space caching, and `invalidate_space_cache()` across all 7 quota-aware protocols for instant post-write and `F5` refresh updates.
- **대시보드 인라인 미니 볼륨 용량 그래프 및 멀티 프로토콜 용량 엔진 통합 (`SFTP`, `WebDAV`, `NFSv3`, `Google Drive`, `OneDrive`, `Dropbox`, `SMB 2/3`):**
  - 연결된 대시보드 드라이브 카드에 **인라인 용량 그래프**(단일 볼륨 가로 프로그레스 바 / 다중 볼륨 최대 10개 세로 막대, 색상 경고 표시)를 추가했습니다. UI 스레드 네트워크 호출 0회·유휴 폴링 없음(NAS HDD 절전 유지)으로 창을 닫은 뒤 상주 메모리는 `2.3 MiB`를 유지합니다.
  - 개별 막대 호버 시 해당 볼륨을 실시간 멀티라인 툴팁(`▸`)으로 강조 표시하고, 클릭 시 각 물리 볼륨을 공유하는 전체 공유 폴더 목록을 상세 창에서 확인할 수 있습니다.
  - **다중 볼륨 NAS 탐지 및 3단계 중복 제거 (`SFTP`, `WebDAV` RFC 4331, `NFSv3` `crossmnt`):** `/` 루트 마운트 시 소용량 OS 루트 파티션(`/dev/md0` 등) 때문에 대용량 파일 복사가 차단되던 문제를 해결하고, `fs_id` + 원시 블록·아이노드 지문 매칭 + OpenZFS 공유 풀 보호를 통해 같은 물리 볼륨을 공유하는 별도 공유 폴더(Btrfs 서브볼륨, `eCryptfs` 암호화 공유 폴더 포함)가 중복 합산·중복 표시되지 않도록 통합했습니다.
  - **쓰기 전 0바이트 `STATUS_DISK_FULL` 선차단(`SFTP`, `NFSv3`)** 및 **WebDAV RFC 4331 단일·다중 볼륨 용량 조회**, **Google Drive `storageQuota` 조회**, **SMB 30초 캐시**, **OneDrive·Dropbox·SMB·WebDAV·Google Drive·NFS·SFTP 전역 캐시 무효화(`F5`/업로드 직후 즉시 갱신)**를 적용했습니다.

### Security, Performance & Reliability / 보안 · 성능 · 안정성 개선
- **Interactive TLS TOFU Hardening, Expired-Cert vs MITM Downgrade Detection & Trust Reset (`SECURITY.md`, `SECURITY.ko.md`):**
  Distinguishes expired WebPKI certificates from MITM self-signed downgrades, adds 1-click saved TLS trust reset, enforces current-user SID SDDL permissions on WinFsp mounts, blocks recursive directory deletion when hidden Windows-unsafe children exist remotely, adds Windows shutdown upload protection, and quarantines interrupted staging files safely on crash recovery.
- **Zero-Copy COW Staging & Streaming WebDAV `PUT`:**
  Eliminates redundant temporary copies during staged uploads with copy-on-write handoff, dynamically guards host free disk space during large staging writes, and streams large WebDAV `PUT` payloads directly from disk with fixed `Content-Length` (`~8 KiB` RAM) and RFC 7616 Digest retry support.
- **Dropbox Explicit Individual OAuth Scopes:**
  Requests only the 5 required individual Dropbox scopes on `/oauth2/authorize` so enabling `Team Scopes` in the Dropbox App Console no longer triggers a business-account login loop.
- **TLS 인증서 만료/다운그레이드 정밀 구분, 스테이징 제로카피·스트리밍 WebDAV `PUT` 및 Dropbox 개인 스코프 명시:**
  WebPKI 인증서 만료와 자체 서명 MITM 다운그레이드 구분·신뢰 초기화, 사용자 SID 격리 권한, 숨김 원격 파일 존재 시 폴더 삭제 차단, 종료 시 업로드 보호 및 비정상 종료 격리 복구, 제로카피 COW 스테이징 + 동적 여유 공간 가드 + 고정 `Content-Length` 스트리밍 WebDAV `PUT`(~8 KiB RAM), Dropbox 개인용 스코프 명시 전송을 적용했습니다.

---

## [v0.1.6] - 2026-12-27

### Added / 주요 기능 추가
- **Native Dropbox HTTP API v2 Engine & OAuth2 PKCE Browser Sign-In — 11th Built-In Protocol ([#1](https://github.com/fail-gonghack/VeloMount/issues/1)):**
  Implemented a pure safe-Rust (`#![forbid(unsafe_code)]`) Dropbox HTTP API v2 backend in `velomount-core` with **zero added external crates** (`316` dependencies, `0` copyleft crates).
  - Supports RFC 8252 loopback + RFC 7636 `S256` PKCE browser sign-in (`token_access_type=offline`, no `client_secret` required for desktop App Keys), automatic single-flight `401` token refresh, and Windows DPAPI refresh-token rotation persistence.
  - Includes RFC 8259 HTTP-Header-Safe `Dropbox-API-Arg` JSON escaping (`\uXXXX` UTF-16 encoding for non-ASCII paths such as Korean Hangul and emoji surrogate pairs), direct 1-RTT HTTP `Range` partial reads (`/2/files/download`), `8 MiB` (`4 MiB`-aligned) streaming `upload_session/{start, append_v2, finish}` uploads with live Dashboard progress, atomic `move_v2` overwrite renames, non-downloadable cloud stub (`.paper`/`.gdoc`) filtering, Remote Folder Browser & Connection Test support, and bilingual Cloud/OAuth setup & troubleshooting guides (`docs/cloud-drive-setup*.md`, including MEGA via `MEGAcmd` WebDAV / MEGA S4).
- **네이티브 Dropbox HTTP API v2 엔진 및 OAuth2 PKCE 브라우저 로그인 추가 — 11번째 내장 프로토콜 ([#1](https://github.com/fail-gonghack/VeloMount/issues/1)):**
  외부 크레이트 추가 없이(`316`개 유지, 카피레프트 `0`건) 순수 안전 Rust(`#![forbid(unsafe_code)]`)로 Dropbox HTTP API v2 네이티브 백엔드를 직접 구현했습니다.
  - 데스크톱 `App Key`만으로 영구 자동 갱신이 가능한 OAuth2 PKCE(`token_access_type=offline`) 브라우저 로그인과 회전 리프레시 토큰 Windows DPAPI 자동 저장을 지원합니다.
  - `Dropbox-API-Arg` 헤더 한글·이모지 `\uXXXX` 유니코드 안전 직렬화, `/2/files/download` 1-RTT 직접 HTTP `Range` 부분 읽기, `8 MiB`(`4 MiB` 배수) 스트리밍 대용량 업로드 세션 및 실시간 업로드 진행률, `move_v2` 덮어쓰기 리네임, 비다운로드 클라우드 문서(`.paper`/`.gdoc`) 안전 필터링, 원격 폴더 브라우저·연결 테스트 통합 및 클라우드 연동·오류 해결 가이드(`docs/cloud-drive-setup.ko.md`, Dropbox `Team Scopes` 루프·MEGA 연동 포함)를 추가했습니다.
- **Global Persistent SSD Block Cache (`L2 Cache`) & Efficiency Report UI:**
  Added an optional shared persistent L2 block cache pool across all 11 remote protocols on internal NVMe or external Thunderbolt/USB SSDs (`velomount-core::disk_cache` + `velomount-app`).
  - **Dual-Zone Aligned Slabs + Scan-Resistant `S3-FIFO`:** Stores only read `256 KiB` / `4 MiB` blocks inside `<= 256 MiB` exFAT/NTFS-safe containers with zero-copy trailer reads, lock-free parallel reads (honest `FILE_FLAG_NO_BUFFERING` Cold Direct I/O measured at `3,680–3,840 MiB/s` internal NVMe / `2,380–2,400 MiB/s` Thunderbolt external SSD), 2-thread parallel writers, post-upload Write-Through seeding, and `100%` hot working-set survival through giant one-shot folder scans.
  - **3-Tier Endurance Presets & Optional AEAD Encryption:** Choose **`Performance`**, **`Balanced`** *(default)*, or **`Endurance (2-Hit)`** *(cuts SSD TBW up to `81.7%`)*, plus optional hardware-accelerated **`AES-256-GCM`** (`ChaCha20-Poly1305` fallback) block encryption protected by a Windows DPAPI master key.
  - **External SSD Hot-Unplug Resilience & Efficiency Report:** Unplugging an external SSD falls back seamlessly to RAM without dropping active mounts and auto-recovers on reconnect; trailing slabs auto-shrink when host free disk space runs low. Includes a 2-tab Win11 Fluent **SSD Block Cache (`Settings` & `Efficiency Report`)** dialog displaying L1/L2/Remote breakdown, saved traffic/time, TBW avoided, a 14-day daily chart, and workload recommendations (`docs/ssd-block-cache*.md`).
- **전역 영구 SSD 블록 캐시(`L2 Cache`) 및 효율 리포트 창 추가:**
  내장 NVMe 또는 썬더볼트/USB 외장 SSD를 11종 원격 프로토콜이 공유하는 영구 블록 캐시 풀로 활용할 수 있습니다.
  - **이중 정렬 슬랩 + 스캔 내성 `S3-FIFO` + 제로카피:** 실제 읽은 `256 KiB` / `4 MiB` 블록만 `<= 256 MiB` 컨테이너(exFAT·NTFS 호환)에 보관하며, 제로카피 트레일러 + 락 없는 병렬 읽기(OS 캐시 우회 Cold `Direct I/O` 실측 내장 NVMe `3,680~3,840 MiB/s` · 썬더볼트 외장 `2,380~2,400 MiB/s`), 2스레드 병렬 기록, 업로드 직후 L2 Write-Through 및 대용량 스캔 속 핫 작업 세트 `100%` 보존을 제공합니다.
  - **3단계 수명·성능 프리셋 & 블록 암호화 & 핫-언플러그 폴백:** `최고 성능` · `균형(권장)` · `수명 보호(2-Hit, SSD 쓰기량 최대 81.7% 절감)` 프리셋, DPAPI 마스터키 기반 `AES-256-GCM` 하드웨어 가속 암호화, 외장 SSD 분리 시 무중단 RAM 폴백 및 자동 복구, 디스크 여유 부족 시 슬랩 자동 축소, 14일 일별 차트와 워크로드 적합성 진단을 제공하는 2-탭 **SSD 블록 캐시(`설정` · `효율 리포트`)** 창 및 사용자 가이드(`docs/ssd-block-cache.ko.md`)를 추가했습니다.

---

## [v0.1.5] - 2026-12-27

### Bug Fixes & Native OneDrive Engine / OneDrive 네이티브 엔진 교체 및 버그 수정
- **Fixed Personal & Business Microsoft OneDrive sign-in and mount failures ([#1](https://github.com/fail-gonghack/VeloMount/issues/1)) — Native Microsoft Graph v1.0 Backend:**
  Replaced `opendal-service-onedrive` with a pure safe-Rust (`#![forbid(unsafe_code)]`) Microsoft Graph v1.0 backend (`velomount-core`), reducing external dependencies from `319` to `316` while keeping zero copyleft crates.
  - Implements RFC 6749 Public Client OAuth2 refresh-token renewal (omits `client_secret` and hardcoded scopes, fixing `AADSTS700025` / `AADSTS65001`), aligns the PKCE scope to `Files.ReadWrite offline_access`, and persists rotated refresh tokens securely via Windows DPAPI.
  - Handles Personal OneDrive quirks cleanly: permissive JSON deserialization skipping Personal Vault, OneNote `package`, and `remoteItem` shortcuts; automatic HTTP `400` `$select` fallback; explicit `Content-Length: 0` on empty `PUT .../content` uploads (fixing HTTP `411 Length Required`); `6.25 MiB` streaming resumable upload sessions (`201 Created` and `200 OK` overwrites, flat RAM); 1-RTT pre-signed CDN Range reads; `cTag` content-tag fingerprinting; and real drive quota reporting.
  - Verified live on both Personal OneDrive (5 GiB) and OneDrive for Business (1024 GiB) mounted simultaneously with the same Public Client ID.
- **개인용·비즈니스 Microsoft OneDrive 접속 불가 해결 ([#1](https://github.com/fail-gonghack/VeloMount/issues/1)) — 네이티브 Microsoft Graph v1.0 백엔드 자체 구현:**
  기존 `opendal-service-onedrive` 의존성을 제거하고 순수 안전 Rust(`#![forbid(unsafe_code)]`)로 Microsoft Graph v1.0 네이티브 백엔드를 직접 구현했습니다(외부 의존성 `319 → 316`개 축소, 카피레프트 `0`건 유지).
  - 퍼블릭 클라이언트(데스크톱 앱) OAuth2 토큰 갱신 시 `client_secret` 및 잘못된 `scope` 전송을 제거해 `AADSTS700025`·`AADSTS65001` 오류를 근본 해결하고, 갱신된 리프레시 토큰을 Windows DPAPI로 안전하게 자동 저장합니다.
  - 개인용 OneDrive 특수 항목(개인 중요 보관소, OneNote `package`, `remoteItem`) 안전 필터링, `$select` 400 자동 폴백, 0바이트 파일 `Content-Length: 0` 명시(`HTTP 411` 방지), 6.25 MiB 스트리밍 대용량 업로드 세션(`201`/`200` 덮어쓰기 모두 지원), 1-RTT CDN Range 부분 읽기, `cTag` 콘텐츠 지문 추적 및 실제 용량 조회를 지원합니다.
- **Prevented concurrent double-upload collisions & post-rename false conflict backups across all Cloud/WebDAV backends (`StagingManager` / `MetadataCache` / `VeloVfs`):**
  - `StagingManager::sync_file_now()` now waits and coalesces with any in-flight background upload instead of launching a duplicate upload session to the same path during rapid atomic-save (`write → close → rename`) workflows, and suppresses spurious error notifications for files deleted mid-upload.
  - Synchronizes server-updated post-rename `cTag`/`eTag` and modification times immediately after `rename` (zero extra round-trips on OneDrive; safe file-entry invalidation on S3, WebDAV, and Google Drive) so overwriting a freshly renamed file within cache TTL no longer triggers false `(conflict - ...)` backup copies or unnecessary cache invalidations.
- **클라우드·WebDAV 동시 중복 업로드 경쟁 및 이름 변경 직후 오탐 충돌 백업 수정:**
  - `write → close → rename` 같은 빠른 원자적 저장 흐름에서 진행 중인 백그라운드 업로드와 동기 업로드가 같은 경로에 중복 전송되던 경쟁 조건을 대기·병합으로 해결하고, 업로드 도중 삭제된 파일의 허위 오류 알림을 차단했습니다.
  - 이름 변경(`rename`) 직후 SharePoint·S3·WebDAV 등에서 갱신된 `cTag`/`eTag`와 수정 시각을 캐시·스테이징에 즉시 동기화하여, 이름 변경 직후 파일을 덮어쓸 때 오탐 충돌 사본이 생성되거나 읽기 캐시가 불필요하게 비워지던 문제를 해결했습니다.

### Added / 주요 기능 및 UX 개선
- **Live Transfer Throughput, Per-File Upload Progress & In-Memory Activity Log Viewer:**
  Displays live read/write throughput and active upload progress bars directly on Dashboard drive cards, paired with an on-demand Fluent **Activity Log** viewer (zero disk logs, level filters, 1-click copy) accessible from the Dashboard and tray menu.
- **Zero-Dependency LAN Server Auto-Discovery (mDNS / DNS-SD):**
  Pure-Rust RFC 6762 / RFC 6763 local network scanner discovers nearby NAS and servers (`SFTP`, `SMB`, `WebDAV`, `FTP`, `NFS`, `HTTP`) with one-click autofill in Edit Profile.
- **Fluent Dashboard & Edit Profile Overhaul:**
  Added native Windows 11 Fluent popup menus, an interactive **Remote Folder Browser** modal for picking mount roots visually, a **Smart Address URI Parser** (`sftp://`, `smb://`, `webdavs://`, UNC `\\host\share`, `user@host:/path`), password visibility toggle, automatic drive display-name suggestion, dirty-state prompt with 1-click **Save & Reconnect**, and drag-and-drop drive profile reordering.
- **실시간 전송 속도·업로드 진행률·메모리 활동 로그 뷰어·LAN 자동 검색(mDNS)·원격 폴더 브라우저 추가:**
  대시보드 카드에 실시간 읽기/쓰기 속도 및 업로드 진행률 표시, 디스크에 로그를 남기지 않는 인메모리 **활동 로그** 창(레벨 필터·원클릭 복사), 외부 크레이트 없는 순수 Rust **mDNS 로컬 NAS/서버 자동 검색**, 시각적 **원격 폴더 브라우저**, 스마트 주소 URI 자동 파싱, 드래그 앤 드롭 드라이브 순서 변경 및 1클릭 **저장 후 재연결**을 추가했습니다.

---

## [v0.1.4] - 2026-12-26

### Performance / 성능 개선
- **3–4× faster large-file writes on WebDAV, FTP/FTPS, S3, OneDrive, and Google Drive (`StagingManager`):**
  Kept the local staging file handle open across consecutive `64 KiB` write/resize/read IRPs instead of reopening and closing the temporary file on every block — eliminating repeated Windows Defender (`MsMpEng.exe`) real-time scan hooks and NTFS handle churn. Verified end-to-end server-committed write throughput jumped **`4.0×` on WebDAV**, **`4.6×` on FTP**, and **`2.6×` on S3** over LAN Wi-Fi while preserving `#![forbid(unsafe_code)]` and cleanly closing handles before snapshot copies, truncations, deletions, and unmount cleanup.
- **WebDAV · FTP/FTPS · S3 · OneDrive · Google Drive 대용량 쓰기 속도 `2.6×~4.6×` 향상:**
  로컬 스테이징 임시 파일을 64 KiB 쓰기마다 반복해서 열고 닫던 병목(Windows Defender 실시간 감시 훅 중복 호출 원인)을 제거해, 쓰기 핸들이 열려 있는 동안 파일 핸들을 재사용하고 닫힘·스냅샷·삭제·언마운트 직전에 안전하게 해제하도록 개선했습니다.

### Bug Fixes / 버그 수정
- **Simultaneous multi-protocol / multi-account mounts to the same server IP (`MountManager`):**
  Dynamically reserves unique WinFsp UNC `share_tag` prefixes (appending `_2`, `_3`, … only when a collision occurs) so mounting multiple protocols or profiles against the same host (e.g., SFTP + WebDAV + FTP on the same NAS IP) simultaneously no longer fails with `STATUS_OBJECT_NAME_COLLISION`, while keeping single-mount Explorer paths unchanged.
- **동일 서버 IP 다중 프로토콜·다중 계정 동시 마운트 충돌 수정:**
  같은 NAS IP에 SFTP · FTP · NFS 등을 동시에 마운트할 때 WinFsp UNC 경로가 겹쳐 실패하던 문제를 수정했습니다. 단일 마운트는 기존처럼 깔끔한 경로를 유지하며, 충돌할 때만 자동으로 고유 접미사(`_2`, `_3` 등)를 부여합니다.

### Release Infrastructure / 릴리스 안내 개선
- Added **`CHANGELOG.md`** and automated GitHub Release workflows to pull each version's patch notes directly into the GitHub Release page.
- 버전별 패치노트(`CHANGELOG.md`)를 추가하고, GitHub Releases 페이지에 해당 버전의 변경 내역이 자동으로 표시되도록 개선했습니다.

---

## [v0.1.3] - 2026-12-26

### Added / 주요 기능 추가
- **Team Shared File Locking & Conflict Backups:** Automatic WebDAV RFC 4918 Class 2 server locks with seamless hidden lockfile fallback for Class 1 WebDAV, SFTP, SMB, FTP, NFS, and cloud drives; per-PC owner identification (`User@PC` or customizable display name); `Locked Files` tray inspection/force-unlock menu; always-on conflict backup copies (`file (conflict - PC - Timestamp).ext`); and secret-free JSON team profile export/import.
- **Custom File Explorer Drive Icons & Windows Lifecycle Polish:** Displays VeloMount's logo icon on mounted drives in File Explorer, auto-refreshes caches on Windows sleep/resume, adds `--minimized` startup flag normalization, and adds a zero-telemetry manual **Check Updates** button in `About`.
- **팀 공유 파일 잠금·충돌 사본 백업·탐색기 드라이브 아이콘·절전 복귀 자동 갱신·수동 업데이트 확인** 기능을 추가했습니다.

---

## [v0.1.2] - 2026-12-25

### Added / 주요 기능 추가
- Added in-app **Feedback** links in the Dashboard header, tray menu, and `About` dialog.
- Added GitHub Issue templates (`Quick Feedback`, `Bug Report`, `Feature Request`) and HiDPI English/Korean UI screenshots in README.
- 앱 내 피드백 진입점(대시보드·트레이·정보 창), GitHub 이슈 템플릿 및 한/영 UI 스크린샷을 추가했습니다.

---

## [v0.1.1] - 2026-12-25

### Added / 주요 기능 추가
- Embedded zero-dependency JSON localization (**English** & **Korean / 한국어**) with automatic Windows display language detection and instant restart-free language switching from the Dashboard bottom bar.
- 외부 크레이트 없는 임베디드 JSON 다국어(**한국어 / 영어**) 자동 감지 및 재시작 없는 실시간 언어 전환 기능을 추가했습니다.

---

## [v0.1.0] - 2026-12-25

### Initial Public Release / 최초 공개 릴리스
- **Zero-SDK WinFsp Native Bridge (`winfsp-dl`):** Pure Rust dynamic loader (`LoadLibraryExW`) directly targeting UTF-16 `FSP_FILE_SYSTEM_INTERFACE` with `catch_unwind` FFI boundaries and zero copyleft dependencies.
- **Anti-Freeze VFS (`velomount-core`, `#![forbid(unsafe_code)]`):** Shell-spam negative caching, thumbnail-storm concurrency semaphore, adaptive 2-tier chunk cache (`256 KiB` random seeks → `4 MiB` sequential + Read-Ahead), and post-flush small-file Write-Through caching.
- **10 Built-In Protocols:** SFTP (Dual-Plane 64-deep pipelining, `AES-256-GCM` default + `Low-Spec Server` `ChaCha20` mode), SMB 2.1/3.0 (custom port + multi-account), NFS v3 (works on Windows Home), WebDAV/WebDAVS (Basic/Bearer/RFC 7616 Digest + TOFU/SHA-256 pin), FTP/FTPES/FTPS (`REST` partial seeks + CP949 fallback), HTTP/HTTPS Autoindex, S3/MinIO/R2/B2, OneDrive (PKCE), Google Drive (PKCE), and Local Folder.
- **Native Win32 Fluent UI (`velomount-app`):** On-demand 2-view Windows 11 Fluent interface (`~3.4 MiB` idle tray RAM after window close), Windows DPAPI credential encryption, and pre-mount Connection Test.
