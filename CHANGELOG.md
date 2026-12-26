# Changelog / 변경 이력

All notable changes to **VeloMount** are documented in this file.
VeloMount의 버전별 주요 성능 개선, 기능 추가 및 버그 수정 내역을 정리합니다.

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
