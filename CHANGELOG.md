# Changelog / 변경 이력

All notable changes to **VeloMount** are documented in this file.
VeloMount의 버전별 주요 성능 개선, 기능 추가 및 버그 수정 내역을 정리합니다.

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
