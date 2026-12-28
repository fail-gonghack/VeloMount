# 클라우드 드라이브 연동 및 OAuth 설정 가이드 (Dropbox · OneDrive · Google Drive · MEGA)

[English](./cloud-drive-setup.md) | **한국어**  
[← VeloMount 메인 설명서(README)로 돌아가기](../README.ko.md)

VeloMount에서 **Dropbox**, **Microsoft OneDrive**, **Google Drive**, 그리고 **MEGA(`MEGAcmd` / MEGA S4)**를 광고나 탐색기 멈춤 없이 로컬 드라이브처럼 마운트하는 설정 순서와, 실제 연동 과정에서 자주 겪는 오류 해결법을 정리한 안내서입니다.

---

<a id="dropbox"></a>
## 1. Dropbox 연동 가이드 (OAuth2 PKCE 자동 갱신)

Dropbox는 무료 개인 계정으로도 개발자 콘솔에서 1분 만에 개인 **App Key**를 만들어 영구 자동 갱신(`refresh_token`)으로 연결할 수 있습니다.

### 1-1. 설정 순서 (최초 1회)

1. VeloMount 실행 → **`+ 드라이브 추가`** → 서비스 종류에서 **`Dropbox — OAuth2 PKCE 브라우저 로그인`** 선택 후 **`[Dropbox 앱 콘솔]`** 버튼 클릭 *(또는 [https://www.dropbox.com/developers/apps](https://www.dropbox.com/developers/apps) 접속)*.
2. 우측 상단 **`Create app`** 클릭 후 아래 항목 선택:
   - **1. Choose an API:** `Scoped access`
   - **2. Choose the type of access you need:** `Full Dropbox` *(내 드롭박스 전체 폴더 접근)*
   - **3. Name your app:** 다른 앱과 겹치지 않는 고유한 이름 입력 *(예: `VeloMount-MyPC-2026`)* → **`Create app`** 클릭
3. **상단 `권한(Permissions)` 탭 설정 (개인 권한 5개만 체크 + `[변경사항 저장]` / `[Submit]` 필수!):**
   - **`권한`** *(영문 UI: `Permissions`)* 탭으로 이동해 **`계정 정보`** 및 **`파일과 폴더`** 구역에서 아래 **5개만** 체크합니다:
     - `account_info.read` *(기본 체크됨 — 탐색기 드라이브 전체/잔여 용량 표시용)*
     - `files.metadata.read` *(기본 체크됨)*
     - `files.metadata.write`
     - `files.content.read`
     - `files.content.write`
   - ⚠️ **주의 1 (팀 전용 권한 체크 금지):** `파일과 폴더` 맨 아래에 섞여 있는 `files.permanent_delete` *(설명: "팀원의 Dropbox 파일과 폴더 영구 삭제")* 와, 그 아래쪽 **`팀` / `멤버` 관련 체크박스(`team_*`, `files.team_*`, `members.*`, `groups.*` 등 설명에 '팀' 또는 '팀원'이 적힌 모든 항목)**는 기업용 Dropbox Business 관리자 전용(`Team Scopes`)이므로 **절대 체크하지 마세요!** *(체크 시 개인 계정 로그인에서 `"업무용 계정으로 로그인하세요."` 오류가 발생합니다 — 아래 문제 해결 ② 참고)*
   - ⚠️ **주의 2 (저장 버튼 클릭):** 체크 후 반드시 우측 상단의 **`[변경사항 저장]`** *(영문/구형 UI는 화면 맨 아래 **`[Submit]`**)* 버튼을 눌러 저장해야 적용됩니다!
4. **상단 `설정(Settings)` 탭에서 Redirect URI 등록 및 `App key` 복사:**
   - 다시 **`설정`** *(영문 UI: `Settings`)* 탭으로 돌아와 아래 **`OAuth 2` → `Redirect URIs`** 입력칸에 아래 주소를 **한 글자도 틀리지 않게 그대로** 붙여넣고 우측 **`[Add]`** *(추가)* 버튼을 누릅니다:
     ```text
     http://127.0.0.1:53682/callback
     ```
   - 같은 화면 상단의 **`App key`** 값을 복사합니다. *(PKCE 방식이므로 `App secret`은 비워두셔도 됩니다.)*
5. **VeloMount에서 로그인 및 연결:**
   - VeloMount의 **`Dropbox 앱 키`** 칸에 복사한 `App key`를 붙여넣고 **`[Dropbox 로그인 (자동 갱신)]`**을 클릭합니다.
   - 브라우저에서 **`계속(Continue)` → `허용(Allow)`**을 누른 뒤, VeloMount 하단 **`[저장 후 연결]`**을 클릭하면 즉시 마운트됩니다.

---

<a id="dropbox-troubleshooting"></a>
### 1-2. Dropbox 로그인 시 자주 겪는 증상 및 해결법

#### ① *"Invalid redirect_uri. It must exactly match one of the redirect URIs..."* 오류가 뜰 때
- **원인 1 (`[Add]` 버튼 누락 — 가장 흔함):** Dropbox 콘솔의 `Redirect URIs` 칸에 주소를 붙여넣기만 하고 오른쪽 **`[Add]`** 버튼을 누르지 않으면 저장되지 않습니다. 반드시 **`[Add]`**를 눌러 입력칸 바로 아래에 `http://127.0.0.1:53682/callback` 항목(우측 `x` 표시 포함)이 추가되어 있는지 확인하세요.
- **원인 2 (슬래시·프로토콜·호스트 불일치):** Dropbox는 문자열이 100% 일치해야 합니다.
  - ✅ 정상: `http://127.0.0.1:53682/callback`
  - ❌ 오류: `http://127.0.0.1:53682/callback/` *(끝에 `/` 붙음)*, `https://...` *(`s` 붙음)*, `http://localhost:53682/callback` *(`localhost` 사용)*

#### ② 이미 로그인된 브라우저인데 *"업무용 계정으로 로그인하세요."* (*"Please sign in with a work account"*) 경고와 함께 로그인 창이 반복될 때
- **원인 (`Team Scopes` 체크 실수):** Dropbox 개발자 콘솔 **`권한(Permissions)`** 탭에서 **`Team Scopes`** *(예: `files.permanent_delete`, `files.team_metadata.write`, `team_info.read`, `members.read`, `groups.read` 등 설명에 **'팀'** 또는 **'팀원'**이 포함된 기업용 Dropbox Business 팀 관리자 전용 권한)*가 **단 1개라도 체크**되어 있으면, Dropbox 서버가 현재 로그인된 **개인 계정(Gmail 등) 세션을 거부**하고 `"업무용 계정으로 로그인하세요."` 배너를 띄우며 로그인 화면으로 되돌립니다.
- **해결 방법:**
  1. Dropbox 개발자 콘솔 → 해당 앱 → **`권한(Permissions)`** 탭으로 이동합니다.
  2. `파일과 폴더` 아래의 `files.permanent_delete`를 포함해 스크롤 아래쪽에 있는 **팀/멤버 관련 체크박스(`team_*`, `files.team_*`, `members.*`, `groups.*` 등)를 모두 체크 해제**합니다.
  3. 개인용 권한 5개(`account_info.read`, `files.metadata.read`, `files.metadata.write`, `files.content.read`, `files.content.write`)만 남기고 **우측 상단 `[변경사항 저장]`** *(영문 콘솔은 하단 `[Submit]`)* 버튼을 클릭합니다.
  4. VeloMount에 파란색 **`[로그인 대기 중 (취소)]`** 버튼이 켜져 있다면 한 번 눌러 취소한 뒤, 다시 **`[Dropbox 로그인 (자동 갱신)]`**을 누르면 개인 계정으로 곧바로 권한 허용(`Allow`) 화면으로 넘어갑니다.

#### ③ 로그인은 성공했는데 연결 테스트나 파일 쓰기에서 권한(`missing_scope` / `invalid_scope`) 오류가 날 때
- **원인:** `권한(Permissions)` 탭에서 체크박스만 누르고 우측 상단 **`[변경사항 저장]`**(또는 하단 **`[Submit]`**)을 누르지 않았거나, 권한을 저장하기 **전에** 먼저 로그인하여 구형 토큰이 발급된 경우입니다.
- **해결 방법:** `권한(Permissions)` 탭에서 5개 항목 체크 및 **`[변경사항 저장]`**을 확인한 뒤, VeloMount에서 **`[Dropbox 로그인 (자동 갱신)]`**을 다시 한 번 눌러 새 토큰을 발급받으세요.

---

<a id="onedrive"></a>
## 2. Microsoft OneDrive 연동 가이드 (개인용 & 비즈니스 공용)

1. VeloMount에서 **`Microsoft OneDrive`** 선택 후 **`[Azure 앱 등록 열기]`** 클릭.
2. Azure 포털 **`앱 등록(App registrations)` → `+ 새 등록(New registration)`** 클릭:
   - **이름:** 자유 입력 *(예: `VeloMount-OneDrive`)*
   - **지원되는 계정 유형:** ***"모든 조직 디렉터리의 계정 및 개인 Microsoft 계정"*** *(개인용 + 회사/학교 계정 모두 지원)* 선택
   - **리디렉션 URI (Redirect URI):** 플랫폼을 **`퍼블릭 클라이언트/네이티브(모바일 및 데스크톱)`**으로 고르고 `http://127.0.0.1:53682/callback` 입력 → **`등록`** 클릭
3. 생성된 앱 개요 화면에서 **`애플리케이션(클라이언트) ID`**를 복사해 VeloMount의 `OAuth Client ID` 칸에 붙여넣습니다. *(데스크톱 퍼블릭 클라이언트는 `Client Secret`을 만들거나 입력하면 오히려 오류(`AADSTS700025`)가 나므로 비워두세요!)*
4. **`[OneDrive 로그인 (자동 갱신)]`** 클릭 → 브라우저 권한 허용 → **`[저장 후 연결]`** 클릭.

---

<a id="google-drive"></a>
## 3. Google Drive 연동 가이드 (개인 데스크톱 OAuth JSON)

비영리 오픈소스 앱에 부과되는 Google의 연간 유료 보안 심사(CASA) 비용 없이 안전하게 사용하기 위해, 본인 Google Cloud 프로젝트의 데스크톱 앱 JSON을 불러와 연결합니다.

1. [Google Cloud Console](https://console.cloud.google.com/)에서 프로젝트 생성 후 **`APIs & Services → Library`**에서 **`Google Drive API`** 활성화.
2. **`OAuth consent screen`**에서 본인 Google 이메일을 테스트 사용자(Test users)에 추가.
3. **`Credentials → + CREATE CREDENTIALS → OAuth client ID`**에서 애플리케이션 유형을 **`데스크톱 앱(Desktop app)`**으로 생성 후 **`JSON 다운로드`**(`client_secret_*.json`) 클릭.
4. VeloMount에서 **`Google Drive`** 선택 → **`[JSON 1클릭 불러오기]`**로 방금 받은 JSON 파일 선택 → **`[Google 로그인 (자동 갱신)]`** 클릭 후 마운트.

---

<a id="mega"></a>
## 4. MEGA 클라우드 연동 가이드 (`MEGAcmd` WebDAV / MEGA S4)

MEGA는 서버도 파일을 볼 수 없는 클라이언트 종단간 암호화(E2EE) 구조이므로 아래 두 가지 공식 경로로 VeloMount에 쾌적하게 마운트할 수 있습니다. *(Windows 탐색기 기본 WebDAV 연결 시 발생하는 **50MB 파일 크기 제한**과 **탐색기 프리징**이 VeloMount에서는 완전히 해소됩니다.)*

### 방법 A. 일반 개인용 MEGA 계정 (`MEGAcmd` 로컬 WebDAV 연동)
1. MEGA 공식 백그라운드 도구인 **[MEGAcmd for Windows](https://mega.io/cmd)**를 설치하고 실행해 로그인합니다:
   ```text
   login 본인이메일@example.com
   webdav /
   ```
2. 출력되는 로컬 WebDAV 주소 *(예: `http://127.0.0.1:4443/...`)*를 복사합니다.
3. VeloMount에서 **`+ 드라이브 추가`** → **`WebDAV`**를 선택하고 **`WebDAV 서버 주소`** 칸에 해당 주소를 붙여넣은 뒤(아이디/비밀번호는 공란) **`[저장 후 연결]`**을 누릅니다.
   - **드라이브 용량 자동 표시:** Windows PC에서 로컬 `MEGAcmd`(`127.0.0.1` / `localhost` / `[::1]`)를 사용 중이면, `MEGAcmd` 내장 WebDAV가 RFC 4331 용량 속성을 반환하지 않더라도 VeloMount가 별도 프로그램 실행이나 비밀번호 재입력 없이 로컬 `MEGAcmd` IPC 파이프로 현재 서비스 중인 URL 일치 여부를 확인해 **Windows 탐색기('내 PC')와 VeloMount 대시보드 모두에 실제 MEGA 총 용량·여유 공간을 자동 표시**합니다.
   - *(한계 안내: 다른 PC/NAS에 띄운 **원격 호스트 `MEGAcmd`** WebDAV로 접속하거나 `MEGAcmd` 서버가 종료된 경우에는 기존과 동일하게 가상 `1.00 PB`로 안전 폴백됩니다.)*

### 방법 B. MEGA S4 오브젝트 스토리지 (`S3 호환 스토리지` 직결)
1. MEGA 웹 콘솔의 **`Object Storage → Keys`**에서 **Access Key**와 **Secret Key**를 발급받고 리전 엔드포인트 *(예: `https://s3.g.s4.mega.io` 또는 해당 리전 URL)*를 확인합니다.
2. VeloMount에서 **`S3 호환 스토리지`**를 선택하고 엔드포인트, 버킷 이름, Access Key ID, Secret Access Key를 입력한 뒤 **`[저장 후 연결]`**을 누릅니다.
