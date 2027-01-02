# VeloMount

[English](./README.md) | **한국어** | [日本語](./README.ja.md) | [简体中文](./README.zh-CN.md) | [繁體中文](./README.zh-TW.md) | [변경 이력 (패치노트)](./CHANGELOG.md)

[![CI](https://github.com/fail-gonghack/VeloMount/actions/workflows/ci.yml/badge.svg)](https://github.com/fail-gonghack/VeloMount/actions/workflows/ci.yml)
[![최신 릴리스 다운로드](https://img.shields.io/github/v/release/fail-gonghack/VeloMount?color=0078D4&label=download)](https://github.com/fail-gonghack/VeloMount/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D4.svg)](#처음-사용하시나요-3단계-간단-설치)
[![지원 언어: 한국어, 영어, 일본어, 중국어 간체, 중국어 번체](https://img.shields.io/badge/지원%20언어-한국어%20%7C%20English%20%7C%20日本語%20%7C%20简体中文%20%7C%20繁體中文-109E60.svg)](#지원-언어)
[![피드백 및 질문](https://img.shields.io/badge/피드백-이슈%20및%20Discussions-8A2BE2.svg)](#피드백-및-소통-창구)

**VeloMount**는 Rust로 처음부터 Windows 환경에 맞춰 네이티브로 설계한 광고 없는 초경량 오픈소스(`Apache-2.0`) 원격 스토리지 드라이브 마운트 프로그램입니다.

**지원 언어:** **한국어**, **영어 (English)**, **일본어 (日本語)**, **중국어 간체 (简体中文)**, **중국어 번체 (繁體中文)** — Windows 표시 언어를 자동 감지하며, 앱 하단 메뉴에서 재시작 없이 실시간 전환할 수 있습니다.

POSIX FUSE 호환 계층이나 무거운 브라우저 기반 UI 없이 **WinFsp Native UTF-16 API**와 직접 연동하여, 평시 **`~3.4 MiB`** 메모리로 트레이에 상주하면서도 Windows 탐색기 프리징 없이 11종의 클라우드·NAS·사내 서버 스토리지를 쾌적하게 마운트합니다.

| 광고 없는 드라이브 대시보드 (평시 트레이 `~3.4 MiB`) | 마운트 전 1클릭 연결 테스트 & Win11 Fluent 설정 |
| :---: | :---: |
| ![VeloMount 드라이브 대시보드](./docs/assets/dashboard-ko.png) | ![VeloMount 드라이브 연결 설정](./docs/assets/edit-profile-ko.png) |

---

## 처음 사용하시나요? 3단계 간단 설치

복잡한 명령어 없이 마우스 클릭만으로 1분 만에 시작할 수 있습니다.

**1단계. WinFsp 설치 (최초 1회만)**
Windows 탐색기에 원격 드라이브를 표시하려면 무료 오픈소스 드라이버인 **WinFsp**가 필요합니다.
👉 [WinFsp 공식 다운로드 페이지](https://winfsp.dev/rel/)에서 최신 `.msi` 설치 파일을 내려받아 실행한 뒤 **Next → Install**을 눌러 설치하세요. *(VeloMount는 WinFsp 바이너리를 포함하지 않습니다. 미설치 상태로 먼저 실행해도 앱 안에서 설치 안내를 띄워 주며, 설치 직후 재시작 없이 바로 마운트할 수 있습니다.)*

**2단계. VeloMount 다운로드 및 실행**
👉 [VeloMount 다운로드 페이지(Releases)](https://github.com/fail-gonghack/VeloMount/releases/latest)에서 편한 방식 하나를 선택하세요.
- **일반 설치형 (초보자 추천):** `velomount-v0.1.11-windows-x64-setup.exe` 실행 → 안내대로 설치 *(관리자 권한 없이 사용자 폴더에 설치 가능)*
- **무설치 포터블:** `velomount-v0.1.11-windows-x64-portable.zip` 압축 해제 → `velomount.exe` 더블클릭

> **파란색 "Windows의 PC 보호(SmartScreen)" 창이 뜨나요?**
> 비영리 오픈소스 초기 버전에는 유료 기업용 코드 서명이 아직 적용되어 있지 않아 Windows가 확인 창을 띄울 수 있습니다. 창 왼쪽의 **`추가 정보`**를 누른 뒤 **`실행`**을 클릭하시면 정상 실행됩니다.

**3단계. 드라이브 연결하기**
1. VeloMount를 실행하면 메인 대시보드 창이 바로 열립니다. *(Windows 표시 언어를 자동 감지하여 한국어·영어·일본어·중국어 간체·중국어 번체로 실행되며, 대시보드 오른쪽 아래 언어 메뉴에서 재시작 없이 실시간 전환할 수 있습니다. Windows 자동 시작 시에는 `--minimized`로 트레이에서 조용히 실행됩니다.)*
2. **`+ 드라이브 추가`**를 누르고 사용 중인 서비스(SFTP, NAS SMB/WebDAV, OneDrive, S3 등)와 서버·계정 정보를 입력합니다.
3. **`연결 테스트`**로 접속을 확인한 뒤 **`저장 후 연결`**을 누르면 Windows 탐색기에 VeloMount 로고 아이콘과 함께 새 드라이브가 바로 나타납니다.
   *(창을 `X`로 닫아도 드라이브 연결은 끊기지 않고 트레이에서 조용히 유지되며, 트레이 아이콘 클릭·우클릭으로 언제든 대시보드 열기·연결·해제·캐시 새로고침·잠금 관리를 할 수 있습니다.)*

<details>
<summary>선택: 터미널(<code>winget</code>) 설치 및 SHA-256 파일 무결성 확인</summary>

`winget`으로 WinFsp 설치:
```powershell
winget install -e --id WinFsp.WinFsp
```

릴리스 페이지의 `SHA256SUMS.txt`와 다운로드한 파일 해시 비교:
```powershell
Get-FileHash .\velomount-v0.1.11-windows-x64-portable.zip -Algorithm SHA256
```

</details>

---

## 기술 스택 및 아키텍처 강점

| 계층 | 사용 기술 | 핵심 장점 |
| --- | --- | --- |
| **커널 브리지** | 자체 구현 **`winfsp-dl`** (Zero-SDK · Zero-Dependency Rust FFI) | POSIX FUSE 변환 없이 Windows 커널(`FSP_FILE_SYSTEM_INTERFACE`)과 UTF-16으로 직결됩니다. WinFsp SDK(`.h`/`.lib`)나 `bindgen` 없이 순수 `cargo build`로 컴파일되며, 모든 C 콜백 경계를 `catch_unwind`로 보호합니다. |
| **VFS & 캐시 엔진** | **`velomount-core`** (`#![forbid(unsafe_code)]`) | 100% 메모리 안전 Rust로 탐색기 프리징을 원천 차단합니다. 탐색기 스팸 네거티브 캐시(`desktop.ini`/`Thumbs.db` 등 원격 RPC `0`회), 썸네일 폭주 동시성 세마포어, **2단계 적응형 청크 캐시**(`256 KiB` 랜덤 시크 → `4 MiB` 순차 + Read-Ahead 자동 승격), 원격 플러시 검증 기반 **소형 파일 Write-Through 캐시**(`<= 1 MiB`)를 통합했습니다. |
| **데스크톱 & 트레이 UI** | 순수 **Win32** + **`dwmapi.dll`** + **`gdiplus.dll`** | Electron·WebView2·상주 GPU 프레임워크 없이 네이티브 Windows 11 Fluent 2-뷰 UI를 구현했습니다(OS 내장 `Segoe Fluent Icons`/`Segoe MDL2 Assets` 런타임 프로브, 로캘별 `Segoe UI`/`Malgun Gothic`/`Yu Gothic UI`/`Microsoft YaHei UI`/`Microsoft JhengHei UI` 자동 선택, 프로필별 네트워크 드라이브/로컬 디스크 마운트 모드, 다크/라이트 실시간 동기화, 커스텀 Fluent 팝업 메뉴, 원격 폴더 브라우저, 실시간 전송 속도·업로드 진행률, 인메모리 활동 로그 뷰어, mDNS LAN 자동 검색, [`crates/velomount-app/locales/`](./crates/velomount-app/locales/) 기반 실시간 5개 언어 지연 로딩 전환). 설정 창을 닫으면 모든 창을 즉시 파괴(`DestroyWindow`)해 마운트를 유지한 채 **`~3.4 MiB`**로 상주합니다. |
| **프로토콜 & 암호화** | 순수 Rust **`russh 0.67+`**, **`rustls 0.23`**, **`ring`**, **`Apache OpenDAL 0.60`** | 메타데이터/데이터 TCP+SSH를 물리 분리한 **Dual-Plane 파이프라이닝 SFTP**(최대 64패킷 Raw 파이프라이닝, `AES-256-GCM` 기본 + 저사양 서버용 `ChaCha20` 모드)와 외부 C 라이브러리 없는 순수 Rust 네이티브 **Microsoft Graph v1.0 OneDrive** · **Dropbox HTTP API v2** · **SMB 2.1/3.0** · **NFS v3** 클라이언트를 내장했습니다. 단일 `ring` 크립토 스택으로 OpenSSL·`aws-lc-rs`를 배제하고 전체 316개 의존성 중 **카피레프트 0건**을 유지합니다. |
| **자격증명 & 호스트 보안** | **Windows DPAPI** + **`zeroize`** + **TOFU / SHA-256 핀 고정** | 디스크(`%APPDATA%\VeloMount\profiles.json`)에 비밀번호·개인키·토큰 평문을 일절 저장하지 않고 Windows DPAPI 암호문으로만 보관합니다. 무검증 `accept-all` 연결을 금지하며, SSH 다중 데이터 세션 **Anti-Split-MITM 지문 핀 고정**, 악성 원격 파일명(`..`, ADS, `CON`/`NUL`) 및 FTP Bounce SSRF 차단을 기본 적용했습니다. |

---

## 지원 프로토콜 (11종)

단일 `~16.9 MiB` 실행 파일(`7.4 MiB` 포터블 ZIP) 하나로 11종의 원격·로컬 스토리지를 모두 지원합니다.

| 프로토콜 | 쓰기 방식 | 주요 기능 |
| --- | --- | --- |
| **SFTP** | 직접 랜덤 쓰기 | Dual-Plane TCP+SSH 분리, 최대 64패킷 Raw 파이프라이닝, `AES-256-GCM` 기본 + `저사양 서버`(`ChaCha20`) 모드, TOFU/`known_hosts`/SHA-256 핀 고정, 투명 자동 재연결 |
| **SMB 2.1 / 3.0 / 3.0.2** | 직접 랜덤 쓰기 | 순수 Rust 유저스페이스 구현(NTLMv2 + HMAC-SHA256 / AES-128-CMAC 서명), **커스텀 포트(예: `:4450`) 연결**, **동일 서버 다중 계정 동시 마운트**(Windows 오류 1219 우회) |
| **NFS v3** | 직접 랜덤 쓰기 | 순수 Rust 유저스페이스 ONC-RPC / Portmapper / MOUNTv3 / NFSv3 — **Windows Home 에디션에서도 별도 기능 설치 없이 동작** |
| **WebDAV / WebDAVS** | 스테이징 업로드 | Nextcloud, ownCloud, Synology/QNAP NAS; Basic, Bearer, **RFC 7616 HTTP Digest** 인증; 자체 서명 사설 HTTPS(TOFU / SHA-256 핀); **RFC 4918 Class 2 공유 파일 잠금** 및 `If-Match` 충돌 사본 보호 |
| **FTP / FTPES / FTPS** | 스테이징 업로드 | 평문, Explicit TLS(`AUTH TLS` + `PROT P`), Implicit TLS; `REST` 바이트 범위 부분 읽기(전체 다운로드 0%), FTP Bounce SSRF 방어, 한글 `UTF-8` + `CP949(EUC-KR)` 자동 폴백 |
| **HTTP / HTTPS 웹 폴더** | 읽기 전용 | Apache, Nginx(HTML/JSON), lighttpd, Caddy, Python 디렉터리 인덱스(Autoindex)를 HTTP `Range` 부분 시크로 마운트 |
| **S3 / MinIO / R2 / B2** | 스테이징 업로드 | AWS SigV4, 가상 폴더 지원, 8 MiB 멀티파트 스트리밍 업로드, 서버사이드 `CopyObject` 리네임, 자체 서명 MinIO TLS 핀/TOFU 지원 |
| **Microsoft OneDrive** | 스테이징 업로드 | 순수 Rust 네이티브 Microsoft Graph v1.0 클라이언트(개인용·비즈니스 모두 지원), RFC 8252 + RFC 7636 퍼블릭 클라이언트 PKCE 로그인 및 DPAPI 리프레시 토큰 자동 회전 저장, 6.25 MiB 스트리밍 대용량 업로드 세션, 1-RTT 사전 서명 CDN Range 읽기 |
| **Dropbox** | 스테이징 업로드 | 순수 Rust 네이티브 Dropbox HTTP API v2 클라이언트, RFC 8252 + RFC 7636 PKCE 브라우저 로그인 및 오프라인 리프레시 토큰 자동 갱신, 한글 유니코드 헤더 안전 인코딩, 8 MiB 스트리밍 대용량 업로드 세션, 1-RTT 직접 HTTP `Range` 읽기 |
| **Google Drive** *(고급)* | 스테이징 업로드 | 개인 Google 데스크톱 앱 `client_secret_*.json` 원클릭 임포트 + PKCE 브라우저 로그인 *(비영리 오픈소스 특성상 연간 유료 CASA 감사 없이 안전하게 사용 가능)* |
| **로컬 폴더** | 직접 / 스테이징 | 로컬 폴더 가상 드라이브 매핑 및 엄격한 읽기 전용 마운트 지원 |

👉 **클라우드 1분 연동 방법 및 오류 해결 (`Dropbox` 로그인 무한 루프/`Team Scopes`·Redirect URI 주의사항, `OneDrive`, `Google Drive`, `MEGA` 연동):** [클라우드 드라이브 연동 및 OAuth 설정 가이드](./docs/cloud-drive-setup.ko.md)

---

## 팀 공유 파일 잠금 및 충돌 보호

여러 명이 같은 NAS 폴더나 **동일한 WebDAV 아이디**를 함께 쓸 때도 덮어쓰기 사고 없이 안전하게 협업할 수 있습니다.

- **동일 계정 공용 지원 & 표시 이름 설정:** 같은 서버 계정을 4~5명이 공유해도 `Windows 사용자명@PC이름`으로 편집자를 자동 구분하며, 대시보드 상단 **`도구 → 공유 잠금 표시 이름 설정`**에서 원하는 이름(예: `홍길동 대리`)으로 자유롭게 바꿀 수 있습니다.
- **후속 사용자 읽기 전용 & 소유자 알림:** 드라이브 설정에서 **`공유 파일 잠금`**을 켜면 타인이 편집 중인 파일은 자동으로 읽기 전용으로 열리고, 누가 편집 중인지 트레이 알림과 `잠긴 파일 관리` 메뉴로 안내합니다.
- **서버별 자동 선택:** 시놀로지·QNAP·Nextcloud·Apache 등 표준 WebDAV 서버에서는 RFC 4918 서버 잠금을, 그 외 서버·프로토콜(Nginx WebDAV·SFTP·SMB·FTP·클라우드 등)에서는 자동 만료 숨김 잠금 파일로 자동 전환합니다.
- **기본 충돌 사본 백업 & 팀 설정 공유:** 잠금 옵션을 꺼두었거나 외부(웹·모바일)에서 동시 수정이 발생해도 원본을 덮어쓰지 않고 `(conflict - PC이름 - 날짜)` 사본으로 자동 보존합니다. **`도구 → 프로필 내보내기/가져오기`**로 비밀번호·토큰이 제외된 안전한 JSON 템플릿을 팀원들과 1클릭으로 공유할 수 있습니다.

👉 **자세한 화면 메시지별 대처법과 FAQ:** [팀 공유 파일 잠금 및 충돌 해결 가이드](./docs/shared-file-locking.ko.md)

---

## 영구 SSD 블록 캐시 (L2 Cache)

내장 NVMe 여유 공간이나 썬더볼트/USB 외장 SSD를 전역 캐시 풀로 할당해 11종 원격 스토리지의 반복 읽기를 로컬 SSD 속도로 가속할 수 있습니다.

- **이중 정렬 슬랩 + L1/L2 `S3-FIFO` + 제로카피:** 전체 파일을 받지 않고 실제 읽은 `256 KiB` / `4 MiB` 블록만 최대 `256 MiB` 컨테이너에 보관하며(exFAT·NTFS 호환), 제로카피 트레일러 + 락 없는 병렬 읽기(OS 캐시 우회 `Direct I/O` 순수 Cold 실측 내장 NVMe **`3,680~3,840 MiB/s`** · 썬더볼트 외장 **`2,380~2,400 MiB/s`**), 2스레드 병렬 Writer, 업로드 직후 L2 Write-Through 및 대용량 스캔 속 핫 작업 파일 `100%` 보존을 제공합니다.
- **3단계 수명·성능 프리셋 & 블록 암호화:** **`최고 성능`** · **`균형(권장)`** · **`수명 보호(2-Hit, SSD 쓰기량 최대 81.7% 절감)`** 프리셋과, 분실 대비 **`AES-256-GCM`** 하드웨어 가속 암호화(Cold 실측 오버헤드 `0.9~4.2%`)를 지원합니다.
- **외장 SSD 핫-언플러그 무중단 폴백 & 자동 용량 회수:** 외장 SSD를 뽑아도 마운트가 끊기지 않고 메모리 캐시로 자동 전환·재연결되며, 호스트 디스크 여유 공간이 부족해지면 꼬리 슬랩을 자동으로 축소해 OS에 공간을 반환합니다. *(가능하면 Windows OS 드라이브 `C:`와 분리된 보조/외장 SSD 배치를 권장합니다.)*

👉 **추천 사용자 직군 · 권장 장비 사양 · 1분 설정 · FAQ:** [영구 SSD 블록 캐시 사용자 가이드](./docs/ssd-block-cache.ko.md)

---

## 성능 실측 요약

아래 수치는 `cargo run --release -p velomount-core --example sftp_mount -- --bench --size-mib 64` 명령으로 누구나 동일 조건에서 재현할 수 있습니다. (전체 LAN/WAN 표, 8종 Wi-Fi LAN 실마운트 실측 및 서버별 암호 튜닝 가이드는 [docs/benchmarks.md](./docs/benchmarks.md) 참고)

| 항목 / 워크로드 | 실측 결과 | 핵심 기술 요인 |
| --- | ---: | --- |
| **평시 트레이 단독 메모리** | **`2.7 ~ 3.4 MiB`** | 온디맨드 Win32 `DestroyWindow` + 워킹셋 트림 |
| **전송 중 메모리 사용량 (Working Set)** | **`~35.9 MiB`** | 엄격한 바이트 상한 LRU `ChunkCache` |
| **LAN (`0 ms`, 루프백 합성) 순차 읽기 (`VFS + RA`, 64K IRP)** | **`259.66 MiB/s`** | `Arc<Vec<u8>>` 제로카피 + 다중 TCP Read-Ahead |
| **WAN (`30 ms` RTT, 합성 프록시) 순차 읽기 (`VFS + RA`)** | **`74.18 MiB/s`** *(Stop-and-Wait `9.91` 대비 **`7.5×`**)* | 64패킷 Raw `SSH_FXP_READ` 파이프라이닝 + Data 3세션 |
| **전송 중 동시 메타데이터 `stat` 지연** | **`p50 0.39 ms`** *(LAN 합성)* / **`0 ms` HoL 지연** *(WAN 합성)* | 물리 분리된 Metadata 전용 TCP+SSH 세션 |
| **Cold 랜덤 시크 (`16×64K`, 고유 4M 청크)** | **`0.009 s`** *(LAN 합성, **`42.4×`** 가속)* / **`30.6 ms`** *(Wi-Fi HTTPS 실측)* | `256 KiB` 적응형 서브청크 페치(전송량 `16×` 절감) |
| **소형 파일 `30×32K` 쓰기 → 직후 읽기** | **`0.0001 s`** *(원격 읽기 0회)* | 원격 플러시 검증 후 Write-Through 청크 캐시 적재 |

---

## 워크스페이스 구조

| 크레이트 | 경로 | 안전성 모델 | 역할 |
| --- | --- | --- | --- |
| **`winfsp-dl`** | [`crates/winfsp-dl`](./crates/winfsp-dl/README.md) | FFI 격리 + `catch_unwind` | 단독 배포 가능한 Zero-SDK · Zero-Dependency WinFsp Native API 런타임 동적 로더 및 안전 Rust `FileSystem` 트레이트 |
| **`velomount-core`** | [`crates/velomount-core`](./crates/velomount-core) | `#![forbid(unsafe_code)]` | 탐색기 프리징 방어 VFS, 메타/네거티브 캐시, 동시성 세마포어, 2단계 적응형 청크 캐시 + Write-Through, 스테이징 업로드 큐, 11종 스토리지 백엔드 |
| **`velomount-app`** | [`crates/velomount-app`](./crates/velomount-app) | `catch_wndproc` 방어 | 순수 Win32 시스템 트레이, 온디맨드 Win11 Fluent 2-뷰 GUI, Windows DPAPI 자격증명 저장소, 트레이 알림 및 자동 실행 관리 |

---

## 지원 언어

- **한국어** (`ko.json`)
- **영어 / English** (`en.json`, 기본 폴백)
- **일본어 / 日本語** (`ja.json`)
- **중국어 간체 / 简体中文** (`zh-CN.json`)
- **중국어 번체 / 繁體中文** (`zh-TW.json`)

실행 시 Windows 표시 언어를 자동으로 감지하며, 대시보드 하단 우측 언어 선택기(`자동 / English / 한국어 / 日本語 / 简体中文 / 繁體中文`)에서 재시작 없이 즉시 전환할 수 있습니다. 사용하지 않는 언어 파일은 지연 로딩되어 평시 상주 메모리를 차지하지 않습니다. 추후 다른 언어 추가 시 [`crates/velomount-app/locales/`](./crates/velomount-app/locales/)에 JSON 파일 하나만 번역해 추가할 수 있어 다국어 기여를 환영합니다.

---

## 피드백 및 소통 창구

VeloMount는 실제 NAS·홈랩·클라우드 사용자분들의 피드백을 바탕으로 빠르게 개선되고 있습니다. 짧은 한 줄 후기나 불편했던 점도 큰 도움이 됩니다!

- **💬 [10초 가벼운 한줄 피드백 남기기](https://github.com/fail-gonghack/VeloMount/issues/new?template=quick_feedback.yml)** — 테스트해 보신 NAS/서버 기종, 좋았던 점, 아쉬운 점을 한 줄이라도 편하게 남겨주세요.
- **💡 [GitHub Discussions (질문 · 설정 팁 · 자유 의견)](https://github.com/fail-gonghack/VeloMount/discussions)** — 사용 중 궁금한 점이나 새로운 기능 아이디어를 자유롭게 나누고 투표(`👍`)할 수 있습니다.
- **🐛 [버그 및 연결 오류 제보](https://github.com/fail-gonghack/VeloMount/issues/new?template=bug_report.yml)** / **✨ [기능 제안](https://github.com/fail-gonghack/VeloMount/issues/new?template=feature_request.yml)** — 실행 중인 VeloMount 대시보드 상단 **`피드백`** 버튼, 트레이 우클릭 메뉴, `정보(About)` 창에서도 바로 열 수 있습니다.
- **🌍 다국어 번역 기여 환영:** [`crates/velomount-app/locales/`](./crates/velomount-app/locales/) 폴더에 JSON 파일 하나만 추가하면 새 언어를 지원할 수 있습니다.

---

## 보안 정책

상세한 보안 아키텍처, TLS 검증 동작 캡처, 취약점 제보 절차는 [SECURITY.ko.md](./SECURITY.ko.md)([English](./SECURITY.md))를 참고하십시오.

---

## 소스에서 빌드하기

### 사전 준비
- Windows 10/11 x64
- Rust **`1.95+`** (`x86_64-pc-windows-msvc` + Visual Studio Build Tools, 또는 `x86_64-pc-windows-gnullvm` + `ring` 빌드용 LLVM-MinGW `PATH` 설정)
- 컴파일 및 유닛 테스트 실행에는 **WinFsp SDK나 `LLVM/libclang`(`bindgen`)이 전혀 필요하지 않습니다.**

### 빌드 · 테스트 · 패키징 명령
```powershell
# 정적 분석(경고 0건) 및 워크스페이스 유닛 테스트 (WinFsp 미설치 환경에서도 동작)
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# 릴리스 실행 파일 빌드 (target\release\velomount.exe)
cargo build --release --locked -p velomount-app

# 실마운트 E2E 자동 검증 (WinFsp 설치 필요)
.\target\release\velomount.exe --self-test 2>&1 | Out-String
cargo run -p winfsp-dl --example memfs -- --self-test
cargo run -p velomount-core --example velo_mount -- --self-test
cargo run -p velomount-core --example sftp_mount -- --self-test

# LAN(0ms) 및 가상 WAN(30ms RTT) SFTP 알고리즘 벤치마크 재현
cargo run --release -p velomount-core --example sftp_mount -- --bench --size-mib 64

# 라이선스·안전성 검사 + THIRD_PARTY_NOTICES.txt 갱신 + dist\ 릴리스 아티팩트 패키징
.\scripts\package-release.ps1
```

---

## 라이선스 및 제3자 고지 (License & Acknowledgments)

본 저장소의 모든 소스 코드는 **Apache License, Version 2.0** (`Apache-2.0`) 하에 배포됩니다. 자세한 내용은 [LICENSE](./LICENSE)와 [THIRD_PARTY_NOTICES.txt](./THIRD_PARTY_NOTICES.txt)를 참조하십시오.

본 소프트웨어는 런타임에 동적 링크(`LoadLibraryExW`) 방식으로 **WinFsp**를 사용하며, WinFsp의 **GPLv3 FLOSS Special Exception** 조항에 따라 아래 저작권 고지를 포함합니다.

> WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos (https://github.com/winfsp/winfsp)

**다운스트림 및 상용(폐쇄 소스) 채택 시 유의사항:** VeloMount와 `winfsp-dl` 자체는 `Apache-2.0` 라이선스이지만, WinFsp의 GPLv3 FLOSS Special Exception은 **자유/오픈소스(FOSS) 라이선스로 배포되는 소프트웨어에만 적용**되며 폐쇄 소스(독점) 소프트웨어와의 결합은 허용되지 않습니다. VeloMount를 포크하거나 `winfsp-dl`을 폐쇄 소스 상용 제품에 통합해 WinFsp와 함께 사용하려면 WinFsp 저작권자로부터 별도의 **WinFsp 상용 라이선스**를 취득해야 합니다.
