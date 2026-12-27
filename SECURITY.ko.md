# 보안 정책 (Security Policy)

[English](./SECURITY.md) | **한국어**

## 지원 버전

| 버전 | 보안 지원 여부 |
| --- | --- |
| `0.1.x` (최신) | 지원 |

## 보안 취약점 제보

**VeloMount** 또는 **`winfsp-dl`**에서 보안 취약점을 발견하신 경우, 익스플로잇 세부 내용을 공개 GitHub 이슈로 올리지 말아 주세요.

대신 이 저장소의 **GitHub Security Advisories** (**Security → Advisories → Report a vulnerability**)를 통해 비공개로 제보해 주시기 바랍니다. 아래 내용을 함께 남겨주시면 신속한 분석에 도움이 됩니다:
- 취약점 개요 및 영향받는 프로토콜·구성 요소 (`sftp`, `smb`, `ftp`, `tls`, `oauth`, `winfsp-dl`, `velomount-app` 등)
- 재현 절차 또는 최소 재현 예시(PoC)
- 알려진 완화 방안이나 수정 제안(선택)

제보가 접수되면 신속히 확인·재현한 뒤 수정 및 공개 일정을 조율합니다.

---

## 보안 아키텍처 및 타협 불가 원칙

VeloMount는 Windows 원격 스토리지 마운트 환경에 맞춘 다층 방어(Defense-in-Depth) 구조로 설계되었습니다.

### 1. 메모리 안전성 및 FFI 경계 격리
- VFS 및 11종 프로토콜 엔진(`crates/velomount-core`)과 모든 예제 코드는 최상단에 **`#![forbid(unsafe_code)]`**를 강제합니다.
- `crates/winfsp-dl`의 모든 C FFI 콜백과 `crates/velomount-app`의 모든 Win32 `WndProc`은 `std::panic::catch_unwind`로 감싸 DLL 경계 너머의 미정의 동작(UB) 전파를 차단합니다.

### 2. DLL 하이재킹 방어
- 모든 런타임 Windows DLL 로드(`winfsp-x64.dll`, `dwmapi.dll`, `gdiplus.dll`)는 `LoadLibraryExW`에 `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`(또는 `LOAD_LIBRARY_SEARCH_SYSTEM32`) 플래그를 지정해 현재 작업 디렉터리 하이재킹을 차단합니다.

### 3. 자격증명 평문 저장 전면 금지
- 비밀번호, SSH 패스프레이즈, 인라인 PEM 개인키, S3 Secret Key, OAuth2 토큰은 메모리에서 `zeroize` 기반 `SecretString`으로 다루며, 디스크(`%APPDATA%\VeloMount\profiles.json`)에는 현재 Windows 사용자 계정에 귀속된 **Windows DPAPI (`CryptProtectData`) 암호문**으로만 저장합니다.
- 프로필 내보내기(`도구 → 프로필 내보내기`)는 `sanitized_for_export`를 거쳐 모든 비밀번호·개인키·토큰을 제거한 안전한 JSON 템플릿만 출력합니다.

### 4. 대화형 TLS 인증서 검증, WebPKI 다운그레이드 차단 및 SSH 호스트 키 보안 (`accept-all` 금지)
- **SSH / SFTP:** `russh >= 0.67.1` + `ring` 기반으로 `CVE-2023-48795`(Terrapin), `RUSTSEC-2026-0494`, `RUSTSEC-2026-0495`, `RUSTSEC-2026-0153`, `RUSTSEC-2024-0450`, `RUSTSEC-2023-0071` 취약점을 모두 차단합니다. 구형 취약 암호(`SHA-1`, `AES-CBC`, `3DES`, `DSA`)와 서버 발신 역방향 채널을 비활성화하며, `PinSha256` · `StrictKnownHosts` · `TrustOnFirstUse`만 허용하고 검증된 SHA-256 호스트 키 지문을 모든 보조 Data TCP 세션에 고정(**Anti-Split-MITM**)합니다.
- **TLS (WebDAVS / 사설 S3 / FTPS / HTTPS 웹 폴더):** `rustls 0.23` + `ring` 기반으로 인증서 서명 검증을 수행하며 무검증 `accept-all` 모드를 제공하지 않습니다.
  - **공인 WebPKI 검증, 만료 구분 및 다운그레이드 영구 차단:** 공인 CA(`SystemRoots`) 검증에 성공한 서버는 `%APPDATA%\VeloMount\known_tls_certs`에 `WEBPKI` 마커와 마지막 검증 인증서 지문을 함께 기록합니다. 이후 공용 Wi-Fi 공격자 등이 같은 호스트에 다른 자체 서명·비신뢰 인증서를 제시하면 VeloMount는 **우회 버튼(`예/아니요`)이 없는 치명 오류 창으로 즉시 차단**합니다. 반면 이전에 검증된 **동일한 공인 인증서**가 단순히 만료된 경우(예: NAS Let's Encrypt 자동 갱신 실패)에는 중간자 공격 오탐 대신 명확한 인증서 만료 경고로 구분 안내하며, 본인이 NAS를 초기화한 경우 **프로필 편집 → 고급 옵션 → `신뢰 기록 초기화`**에서 강한 경고 확인 후 복구할 수 있습니다.
  - **자체 서명 인증서 조용한 자동 신뢰 금지:** 자격증명이 전송되기 직전 TLS 핸드셰이크 단계에서 연결을 중단하고 SHA-256 지문을 표시한 뒤 사용자 확인을 요청합니다(기본 선택 = **`아니요`**):
    - **공인 인터넷 호스트:** 중간자 공격(MITM)·공용 Wi-Fi 가로채기 위험을 알리는 강한 경고 창을 표시합니다.
    - **사설 LAN / 홈랩 호스트**(`RFC 1918`, 루프백, 링크-로컬, `.local`, 단일 호스트명): 집·회사 등 신뢰할 수 있는 네트워크인지 확인한 뒤 지문을 핀 고정합니다.
    - **저장된 지문 불일치:** **이전 저장 지문**과 **현재 서버 지문**을 나란히 비교해 표시합니다.
  - **무인 자동 마운트 안전성:** Windows 로그인 시 백그라운드 `auto_mount` 경로는 미등록 자체 서명 인증서를 자동 승인하지 않고 안전하게 중단합니다.
  - **주요 클라우드 백엔드:** OneDrive, Dropbox, Google Drive 및 표준 AWS S3는 `SystemRoots`만 엄격히 적용합니다.

#### Windows 11 실제 TLS 보안 시나리오 검증 캡처

| 1. 공인 인터넷 자체 서명 인증서 차단 경고 (기본값 = 아니요) | 2. 기존 저장 지문 불일치 경고 (이전 vs 현재 SHA-256 비교) |
| :---: | :---: |
| ![공인 인터넷 비신뢰 TLS 경고](./docs/assets/tls-public-warning-ko.png) | ![TLS 인증서 지문 변경 경고](./docs/assets/tls-fingerprint-changed-ko.png) |

| 3. 공인 WebPKI → 자체 서명 다운그레이드 무조건 차단 (우회 불가) | 4. 사설 LAN / NAS 최초 연결 신뢰 환경 확인 (예/아니요) |
| :---: | :---: |
| ![WebPKI 다운그레이드 무조건 차단](./docs/assets/tls-webpki-downgrade-ko.png) | ![사설 LAN NAS 최초 연결 신뢰 확인](./docs/assets/tls-lan-prompt-ko.png) |

### 5. 다중 사용자 Windows 격리 (사용자 SID SDDL & 사용자별 UNC 네임스페이스)
- 마운트된 가상 드라이브의 기본 보안 기술자(SDDL)에 `Everyone (WD)`이나 `Authenticated Users (AU)` 대신 현재 Windows 사용자 SID만 명시적으로 부여(`O:<UserSID>G:<UserSID>D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;<UserSID>)`)하여 공용 PC의 다른 로컬 계정이 마운트된 원격 자격증명에 접근하는 것을 차단합니다.
- WinFsp UNC Prefix를 Windows 사용자 식별자별로 분리(`\\velo-<hash>\<share>`)해 동일 PC의 다른 사용자 세션 간 이름 충돌(`STATUS_OBJECT_NAME_COLLISION`)과 교차 접근을 방지합니다.

### 6. 신뢰할 수 없는 원격 서버 및 데이터 무결성 방어
- **악성 원격 파일명 필터링:** `..`, `\`, NTFS 대체 데이터 스트림(`:Zone.Identifier`), 제어 문자, Windows 예약 디바이스명(`CON`/`NUL`/`PRN`/`COM1`..`LPT9`)이 탐색기에 전달되지 않도록 사전에 차단합니다.
- **비필터링 원본 목록 기반 빈 폴더 삭제 보호:** 재귀 삭제를 수행하는 클라우드·WebDAV 프로토콜(WebDAV `DELETE`, OneDrive Graph `DELETE`, Dropbox `delete_v2`의 `.paper`/`.gdoc` 포함, Google Drive)에서 폴더를 삭제하기 전 **필터링 전 원본 원격 목록**을 확인해, Windows에서 숨겨진 파일이나 비호환 파일명이 남아 있는 폴더가 실수로 통째로 삭제되는 사고를 차단합니다.
- **잘린 스테이징 업로드 차단:** 로컬 스테이징 쓰기 중 용량 초과(`DiskFull`) 등 오류가 발생하면 해당 파일을 오염 상태로 표시해 즉시 회수하고, 잘린 불완전 파일이 원격 서버를 덮어쓰지 못하게 차단합니다.
- **원격 공유 잠금 소유자 문자열 정화:** 공유 폴더의 `.velolock.*` 파일이나 WebDAV `<owner>` XML에서 읽은 타인 이름은 제어 문자와 Unicode BiDi 스푸핑 제어 문자(`U+202A..U+202E`, `U+2066..U+2069`, `U+200E..U+200F`)를 제거하고 공백을 정규화한 뒤 48자 이내로 잘라 트레이 알림 사회공학 스푸핑을 방어합니다.
- **전송 계층 및 OAuth 보안:**
  - SFTP에서 요청 크기를 초과하는 악성 `SSH_FXP_DATA` 응답을 즉시 전송 위반으로 거부합니다.
  - FTP/FTPS는 서버가 `PASV`/`EPSV`로 내려주는 IP를 무시하고 제어 채널 피어 IP로만 데이터 소켓을 열어 FTP Bounce / SSRF(`CVE-2020-8284`)를 차단합니다.
  - OAuth2 PKCE 로그인은 루프백 `127.0.0.1`에서 RFC 7636 `S256` 코드 챌린지와 상수시간 CSRF `state` 검증을 강제합니다.

### 7. 현재 범위 및 후속 강화 예정 항목 (투명 공개)
현재 아키텍처의 한계와 차기 보안·내구성 마일스톤 범위를 투명하게 공개합니다.
- **로컬 스테이징 디렉터리 및 내구성:** `StageAndUpload` 백엔드(WebDAV, S3, FTP, OneDrive, Dropbox, Google Drive)의 업로드 대기 파일은 `%LOCALAPPDATA%\VeloMount\staging\<profile-id>\active\`에 저장되며, 제로카피 직접 스트리밍(동시 쓰기 시 자동 Copy-on-Write, WebDAV 고정 `Content-Length` 스트리밍 `PUT`)과 고정 `2 GiB` 제한을 대체하는 동적 시스템 드라이브 여유 공간 보호(최소 `4 GiB` 보존)가 적용됩니다. 업로드 진행 중 Windows 종료·로그오프를 시도하면 `ShutdownBlockReasonCreate` / `WM_QUERYENDSESSION`으로 종료를 지연시켜 데이터 손실을 막으며, 비정상 종료·정전·오프라인 해제 등으로 업로드되지 못한 잔여 파일은 다음 실행 또는 해제 시 원래 파일명과 `RECOVERY_INFO.txt` 안내 파일이 포함된 `%LOCALAPPDATA%\VeloMount\staging\<profile-id>\recovered-<timestamp>\` 폴더로 안전 격리되고 트레이 알림 클릭으로 바로 열 수 있습니다. 재시작 시 자동 재업로드 저널과 스테이징 파일 암호화(선택적 L2 SSD 읽기 캐시 `AES-256-GCM` 암호화와 별개)는 차기 마일스톤에서 적용 예정입니다.
- **대소문자 구분 원격 서버 동명 파일:** 대소문자를 구분하는 서버(Linux SFTP/NFS/WebDAV, S3)의 같은 폴더에 대소문자만 다른 파일(`Report.docx`와 `report.docx`)이 공존할 경우, 대소문자를 구분하지 않는 Windows 탐색기에서는 현재 한 항목만 표시됩니다. 충돌 감지 경고 및 읽기 전용 보호 기능을 차기 마일스톤에 추가할 예정입니다.
- **SMB 프로토콜 범위:** 내장 유저스페이스 SMB 클라이언트는 SMB `2.0.2 / 2.1 / 3.0 / 3.0.2` 및 NTLMv2 + HMAC-SHA256 / AES-128-CMAC 서명을 지원하며, SMB `3.1.1` 전송 암호화와 Kerberos 인증은 아직 미구현 상태입니다.
