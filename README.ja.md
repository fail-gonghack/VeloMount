# VeloMount

[English](./README.md) | [한국어](./README.ko.md) | **日本語** | [简体中文](./README.zh-CN.md) | [繁體中文](./README.zh-TW.md) | [変更履歴 (Changelog)](./CHANGELOG.md)

[![CI](https://github.com/fail-gonghack/VeloMount/actions/workflows/ci.yml/badge.svg)](https://github.com/fail-gonghack/VeloMount/actions/workflows/ci.yml)
[![最新リリースをダウンロード](https://img.shields.io/github/v/release/fail-gonghack/VeloMount?color=0078D4&label=download)](https://github.com/fail-gonghack/VeloMount/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D4.svg)](#初心者向け-3-ステップ簡単導入)
[![対応言語: English, 한국어, 日本語, 简体中文, 繁體中文](https://img.shields.io/badge/languages-English%20%7C%20한국어%20%7C%20日本語%20%7C%20简体中文%20%7C%20繁體中文-109E60.svg)](#対応言語)
[![フィードバック & Discussions](https://img.shields.io/badge/feedback-Issues%20%26%20Discussions-8A2BE2.svg)](#フィードバックコミュニティ)

**VeloMount** は、Rust で Windows 専用にゼロからネイティブ設計した、広告なし・超軽量のオープンソース (`Apache-2.0`) リモートストレージ・ドライブマウンターです。

**対応言語:** **日本語**、**English**、**한국어**、**简体中文**、**繁體中文** — Windows の表示言語を自動検出し、アプリ右下メニューから再起動なしでリアルタイムに切り替えられます。

POSIX FUSE 互換レイヤーや重いブラウザーベースの UI を一切使わず、Windows カーネルとネイティブ UTF-16 の **WinFsp API** で直結。待機時のトレイ常駐メモリを **`~3.4 MiB`** に抑えながら、Windows エクスプローラーのフリーズを防ぎつつ 11 種類のクラウド・NAS・サーバーストレージを快適にマウントできます。

| 広告なしのドライブダッシュボード（待機トレイ `~3.4 MiB`） | マウント前ワンクリック接続テスト & Win11 Fluent 設定 |
| :---: | :---: |
| ![VeloMount Drive Dashboard](./docs/assets/dashboard-en.png) | ![VeloMount Drive Settings](./docs/assets/edit-profile-en.png) |

---

## 初心者向け 3 ステップ簡単導入

コマンド操作は不要です。マウスクリックだけで 1 分以内に使い始められます。

**ステップ 1. WinFsp をインストール（初回のみ）**
Windows エクスプローラーにリモートドライブを表示するため、無料のオープンソースドライバー **WinFsp** を先にインストールします。
👉 [WinFsp 公式ダウンロードページ](https://winfsp.dev/rel/) を開き、最新の `.msi` インストーラーをダウンロードして実行し、**Next → Install** をクリックしてください。*（VeloMount は WinFsp バイナリを同梱しません。未導入のまま起動してもアプリ内から案内が表示され、導入後は再起動なしでそのままマウントできます。）*

**ステップ 2. VeloMount をダウンロードして起動**
👉 [VeloMount Releases ページ](https://github.com/fail-gonghack/VeloMount/releases/latest) からお好みの形式を選択してください：
- **通常インストーラー（おすすめ）：** `velomount-v0.1.11-windows-x64-setup.exe` を実行してウィザードに従います*（既定でユーザー単位インストールのため管理者 UAC 権限不要）*。
- **ポータブル ZIP（インストール不要）：** `velomount-v0.1.11-windows-x64-portable.zip` を任意のフォルダーに展開し、`velomount.exe` をダブルクリックします。

> **青い「Windows によって PC が保護されました」(SmartScreen) 画面が出た場合**
> 非営利の初期オープンソースリリースには有料 EV コード署名証明書をまだ適用していないため、Windows が標準警告を表示する場合があります。左側の **`詳細情報`** をクリックし、**`実行`** を押すと正常に起動します。

**ステップ 3. ドライブを接続**
1. VeloMount を起動するとメインダッシュボードがそのまま開きます*（Windows 表示言語に合わせて日本語・英語・韓国語・中国語で自動起動し、右下の言語メニューから再起動なしで切替可能。Windows 自動起動時は `--minimized` でトレイに静かに常駐します）*。
2. **`+ ドライブ追加`** をクリックし、利用するサービス（SFTP、NAS SMB/WebDAV、OneDrive、S3 など）とサーバー／アカウント情報を入力します。
3. **`接続テスト`** で接続を確認したら **`保存して接続`** をクリックすると、VeloMount のドライブアイコン付きでエクスプローラーにすぐ表示されます。
   *（ウィンドウを `×` で閉じてもドライブ接続は切れずトレイで静かに維持されます。トレイアイコンのクリック／右クリックからいつでもダッシュボード再表示・接続／切断・キャッシュ更新・ロック管理が可能です。）*

<details>
<summary>任意: ターミナル (<code>winget</code>) インストール &amp; SHA-256 チェックサム検証</summary>

`winget` で WinFsp をインストール：
```powershell
winget install -e --id WinFsp.WinFsp
```

リリースページの `SHA256SUMS.txt` とダウンロード済みファイルのハッシュを照合：
```powershell
Get-FileHash .\velomount-v0.1.11-windows-x64-portable.zip -Algorithm SHA256
```

</details>

---

## 技術スタックとアーキテクチャの強み

| レイヤー | 採用技術 | 強み・メリット |
| --- | --- | --- |
| **カーネルブリッジ** | 独自実装 **`winfsp-dl`**（Zero-SDK・Zero-Dependency Rust FFI） | POSIX FUSE 変換を挟まず `FSP_FILE_SYSTEM_INTERFACE` とネイティブ UTF-16 で直結。WinFsp SDK (`.h`/`.lib`) や `bindgen` なしで純粋な `cargo build` が可能。すべての C コールバックを `catch_unwind` で保護。 |
| **VFS & キャッシュエンジン** | **`velomount-core`** (`#![forbid(unsafe_code)]`) | 100% メモリ安全な Rust でエクスプローラーのフリーズを徹底防止。シェル由来のスパム探索に対するネガティブキャッシュ（`desktop.ini`/`Thumbs.db` のリモート RPC `0` 回）、サムネイル集中時の同時実行セマフォ、適応型 2 段階チャンクキャッシュ（ランダムシーク `256 KiB` → 順次読み取り `4 MiB` + Read-Ahead）、フラッシュ検証済み小容量ファイル Write-Through キャッシュ（`<= 1 MiB`）を統合。 |
| **デスクトップ & トレイ UI** | 純粋 **Win32** + **`dwmapi.dll`** + **`gdiplus.dll`** | Electron・WebView2・常駐 GPU フレームワーク不要。ネイティブ Windows 11 Fluent 2 ビュー UI（OS 内蔵 `Segoe Fluent Icons` / `Segoe MDL2 Assets` 実行時検出、言語別 `Yu Gothic UI` / `Segoe UI` / `Malgun Gothic` / `Microsoft YaHei UI` / `Microsoft JhengHei UI` フォント自動選択、プロファイル別ネットワークドライブ／ローカルディスク切替、ダーク／ライト自動同期、カスタム Fluent ポップアップメニュー、リモートフォルダーブラウザー、リアルタイム転送速度・進捗、インメモリアクティビティログ、mDNS LAN 検出、[`crates/velomount-app/locales/`](./crates/velomount-app/locales/) による 5 言語即時切替）。設定画面を閉じるとウィンドウを完全破棄 (`DestroyWindow`) し、マウントを維持したまま **`~3.4 MiB`** で常駐。 |
| **プロトコル & 暗号化** | 純粋 Rust **`russh 0.67+`**、**`rustls 0.23`**、**`ring`**、**`Apache OpenDAL 0.60`** | メタデータとデータを物理分離した **Dual-Plane パイプライン SFTP**（最大 64 パケット Raw パイプライン、`AES-256-GCM` 既定 + 低スペックサーバー用 `ChaCha20` モード）、外部 C ライブラリ不要の純粋 Rust ネイティブ **Microsoft Graph v1.0 OneDrive**・**Dropbox HTTP API v2**・**SMB 2.1/3.0**・**NFS v3** クライアントを搭載。単一の監査済み `ring` 暗号スタック（OpenSSL・`aws-lc-rs` 排除、全 316 依存中 **コピーレフト 0 件**）。 |
| **認証情報 & ホスト保護** | **Windows DPAPI** + **`zeroize`** + **TOFU / SHA-256 ピニング** | ディスク (`%APPDATA%\VeloMount\profiles.json`) へパスワード・秘密鍵・トークンの平文を一切保存せず Windows DPAPI 暗号文のみ保存。無検証 `accept-all` モードを禁止し、SSH 複数データセッションで Anti-Split-MITM 指紋ピン固定、悪意あるリモートファイル名 (`..`, ADS, `CON`/`NUL`) や FTP Bounce SSRF をブロック。 |

---

## 対応プロトコル（11 種類）

単一の `~16.9 MiB` 実行ファイル（`7.4 MiB` ポータブル ZIP）で 11 種類のリモート／ローカルストレージに対応します：

| プロトコル | 書き込み方式 | 主な機能 |
| --- | --- | --- |
| **SFTP** | 直接ランダム書き込み | Dual-Plane TCP+SSH 分離、64 並列 Raw パイプライン、`AES-256-GCM` 既定 + `低スペックサーバー` (`ChaCha20`) モード、TOFU / `known_hosts` / SHA-256 ピン固定、透過自動再接続 |
| **SMB 2.1 / 3.0 / 3.0.2** | 直接ランダム書き込み | 純粋 Rust ユーザー空間クライアント（NTLMv2 + HMAC-SHA256 / AES-128-CMAC 署名）、**非標準カスタムポート接続（例: `:4450`）**、**同一サーバーへの複数アカウント同時マウント**（Windows エラー 1219 回避） |
| **NFS v3** | 直接ランダム書き込み | 純粋 Rust ユーザー空間 ONC-RPC / Portmapper / MOUNTv3 / NFSv3 — **Windows Home エディションでも追加機能なしで動作** |
| **WebDAV / WebDAVS** | ステージング送信 | Nextcloud、ownCloud、Synology/QNAP NAS 対応。Basic・Bearer・**RFC 7616 HTTP Digest** 認証、LAN 自己署名 HTTPS (TOFU / SHA-256 ピン)、**RFC 4918 Class 2 共有ファイルロック** & `If-Match` 競合コピー保護 |
| **FTP / FTPES / FTPS** | ステージング送信 | 平文、Explicit TLS (`AUTH TLS` + `PROT P`)、Implicit TLS、`REST` 範囲読み込み（全量 DL なし）、FTP Bounce SSRF 防御、`UTF-8` + `CP949 (EUC-KR)` 自動フォールバック |
| **HTTP / HTTPS Web フォルダー** | 読み取り専用 | Apache、Nginx (HTML/JSON)、lighttpd、Caddy、Python のディレクトリ一覧 (Autoindex) を HTTP `Range` 部分シークでマウント |
| **S3 / MinIO / R2 / B2** | ステージング送信 | AWS SigV4、仮想フォルダー対応、8 MiB ストリーミング・マルチパート送信、サーバー側 `CopyObject` リネーム、セルフホスト MinIO 向け TLS ピン／TOFU |
| **Microsoft OneDrive** | ステージング送信 | 純粋 Rust ネイティブ Microsoft Graph v1.0 クライアント（個人・法人両対応）、RFC 8252 + RFC 7636 Public Client PKCE サインイン & DPAPI リフレッシュトークン自動ローテーション保存、6.25 MiB ストリーミング送信セッション、1-RTT 署名済み CDN Range 読み込み |
| **Dropbox** | ステージング送信 | 純粋 Rust ネイティブ Dropbox HTTP API v2 クライアント、RFC 8252 + RFC 7636 PKCE ブラウザーサインイン & オフライン自動更新、Unicode 安全ヘッダーエスケープ、8 MiB ストリーミング送信、1-RTT 直接 HTTP `Range` 読み込み |
| **Google Drive** *（上級者向け）* | ステージング送信 | 個人用 Google Desktop OAuth `client_secret_*.json` のワンクリック読込 + PKCE ブラウザーサインイン*（オープンソース向け有料年次 CASA 審査を回避）* |
| **ローカルフォルダー** | 直接 / ステージング | ローカルディレクトリのドライブ割り当て、厳格な読み取り専用マウント対応 |

👉 **クラウド 1 分連携手順 & トラブルシューティング（Dropbox `Team Scopes` / Redirect URI 注意点、OneDrive、Google Drive、MEGA 連携）：** [Cloud Drive & OAuth Setup Guide (English)](./docs/cloud-drive-setup.md)

---

## 共有ファイルロック & 競合保護

複数人で同じ NAS フォルダーや **同一の WebDAV アカウント** を共有していても、上書き事故を防ぎ安全に共同作業できます：

- **PC 別の所有者識別 & 任意表示名：** 4〜5 人が同じアカウントを使っていても `Windowsユーザー名@PC名` で編集者を自動判別。ダッシュボード **`ツール → 共有ロックの表示名`** から分かりやすい名前（例: `佐藤 - デザイン`）へ変更できます。
- **自動読み取り専用 & 編集者通知：** ドライブ設定で **`共有ロック`** を有効にすると、他人が編集中のファイルは自動的に読み取り専用で開かれ、現在の編集者名がトレイ通知と **`ロック中のファイル`** メニューに表示されます。
- **サーバー別自動切替：** Synology・QNAP・Nextcloud・Apache では標準 RFC 4918 Class 2 サーバーロックを自動使用し、Class-1 WebDAV (Nginx)・SFTP・SMB・FTP・NFS・クラウドでは自動タイムアウト付きの軽量隠しロックファイルへ自動切替します。
- **常時有効な競合バックアップ & チーム設定共有：** ロックをオフにしている場合や Web／モバイルからの同時編集が発生しても、元ファイルを壊さず `file (conflict - PCName - Timestamp).ext` として退避保存。**`ツール → プロファイルをエクスポート／インポート`** でパスワード・トークンを除いた安全な JSON テンプレートをチームへ 1 クリック配布できます。

👉 **通知メッセージ別の対処法 & FAQ：** [Shared File Locking & Conflict Guide (English)](./docs/shared-file-locking.md)

---

## 永続 SSD ブロックキャッシュ（L2 キャッシュ）

内蔵 NVMe の空き容量や Thunderbolt／USB 外付け SSD を共有キャッシュプールとして割り当て、11 種類すべてのプロトコルで繰り返し読み込みをローカル SSD 速度へ高速化できます：

- **二重整列スラブ + L1/L2 `S3-FIFO` + ゼロコピー：** ファイル全体ではなく実際に読み込んだ `256 KiB` / `4 MiB` ブロックのみを最大 `256 MiB` コンテナー（exFAT/NTFS 安全）へ保存。ゼロコピートレーラー読み込み（OS キャッシュ非経由の `FILE_FLAG_NO_BUFFERING` Cold Direct I/O 実測：内蔵 NVMe **`3,680–3,840 MiB/s`** / Thunderbolt 外付け SSD **`2,380–2,400 MiB/s`**）、2 スレッド並列書き込み、アップロード直後 Write-Through、巨大スキャン耐性（ホット作業セット `100%` 保持）を実現。
- **3 段階プリセット & 暗号化：** **`高性能`**・**`バランス（推奨）`**・**`長寿命 (2-Hit)`** *（SSD 書き込み量 TBW を最大 `81.7%` 削減）* に加え、ハードウェア加速 **`AES-256-GCM`** 暗号化（AES-NI CPU 上で Cold 負荷 `0.9–4.2%`）に対応。
- **外付け SSD ホット抜去耐性 & 自動縮小：** ポータブル SSD を抜いてもドライブ接続を落とさず RAM キャッシュへ自動フォールバックし、再接続で自動復帰。ホスト空き容量が減ると末尾の `256 MiB` スラブを自動縮小して OS へ返還します。*（OS ドライブ `C:` とは別のセカンダリ／外付け SSD 配置を推奨します。）*

👉 **推奨用途・ハードウェア目安・設定手順・FAQ：** [Persistent SSD Block Cache Guide (English)](./docs/ssd-block-cache.md)

---

## パフォーマンス実測ハイライト

以下の数値は `cargo run --release -p velomount-core --example sftp_mount -- --bench --size-mib 64` で誰でも同一条件で再現できます（全 LAN/WAN 表、Wi-Fi LAN 実マウント計測、暗号チューニング指針は [docs/benchmarks.md](./docs/benchmarks.md) 参照）：

| 項目 / ワークロード | 実測値 | 技術的要因 |
| --- | ---: | --- |
| **待機時トレイ常駐メモリ** | **`2.7 ~ 3.4 MiB`** | オンデマンド Win32 `DestroyWindow` + Working Set トリム |
| **転送中のメモリ使用量 (Working Set)** | **`~35.9 MiB`** | 厳格なバイト上限付き LRU `ChunkCache` |
| **LAN (`0 ms`, ループバック合成) 順次読込 (`VFS + RA`, 64K IRP)** | **`259.66 MiB/s`** | ゼロコピー `Arc<Vec<u8>>` ブロック + マルチ TCP Read-Ahead |
| **WAN (`30 ms` RTT, 合成プロキシ) 順次読込 (`VFS + RA`)** | **`74.18 MiB/s`** *(`9.91` 逐次比 **`7.5×`**)* | 64 並列 Raw `SSH_FXP_READ` パイプライン + Data 3 セッション |
| **飽和転送中の同時 `stat` 応答遅延** | **`p50 0.39 ms`** *(LAN 合成)* / **`0 ms` HoL 遅延** *(WAN 合成)* | 物理分離された Metadata 専用 TCP+SSH レーン |
| **Cold ランダムシーク (`16×64K`, 異なる 4M チャンク)** | **`0.009 s`** *(LAN 合成、**`42.4×`** 高速化)* / **`30.6 ms`** *(Wi-Fi HTTPS 実測)* | 適応型 `256 KiB` サブチャンク取得（通信量 `16×` 削減） |
| **小ファイル `30×32K` 書込 → 直後読込** | **`0.0001 s`** *(リモート読込 0 回)* | フラッシュ検証済み Write-Through チャンクキャッシュ |

---

## ワークスペース構成

| クレート | パス | 安全性モデル | 役割 |
| --- | --- | --- | --- |
| **`winfsp-dl`** | [`crates/winfsp-dl`](./crates/winfsp-dl/README.md) | FFI 隔離 + `catch_unwind` | 独立配布可能な Zero-SDK・Zero-Dependency WinFsp Native API 動的ローダー & 安全 Rust `FileSystem` トレイト |
| **`velomount-core`** | [`crates/velomount-core`](./crates/velomount-core) | `#![forbid(unsafe_code)]` | フリーズ防止 VFS、メタ／ネガティブキャッシュ、同時実行セマフォ、適応型 2 段階チャンクキャッシュ + Write-Through、ステージング送信キュー、全 11 プロトコルバックエンド |
| **`velomount-app`** | [`crates/velomount-app`](./crates/velomount-app) | `catch_wndproc` 保護 | ネイティブ Win32 システムトレイ、オンデマンド Win11 Fluent 2 ビュー GUI、Windows DPAPI 認証情報保管庫、トレイ通知、自動起動管理 |

---

## 対応言語

- **English** (`en.json`, 既定フォールバック)
- **한국어 / Korean** (`ko.json`)
- **日本語 / Japanese** (`ja.json`)
- **简体中文 / Simplified Chinese** (`zh-CN.json`)
- **繁體中文 / Traditional Chinese** (`zh-TW.json`)

起動時に Windows の表示言語を自動検出し、ダッシュボード右下の言語メニュー（`自動 / English / 한국어 / 日本語 / 简体中文 / 繁體中文`）から再起動なしでいつでも切り替えられます。また、未使用言語の JSON は遅延ロードされるため待機時メモリを消費しません。[`crates/velomount-app/locales/`](./crates/velomount-app/locales/) に JSON を 1 つ追加するだけで他言語にも対応できるため、翻訳 PR も歓迎します！

---

## フィードバック・コミュニティ

VeloMount は NAS・ホームラボ・クラウドストレージの実ユーザーからのフィードバックで日々改善されています。一言のご感想でも大きな励みになります！

- **💬 [10 秒ひとことフィードバック](https://github.com/fail-gonghack/VeloMount/issues/new?template=quick_feedback.yml)** — 試した NAS／サーバー機種、良かった点、気になった点をお気軽にどうぞ*（日本語・英語・韓国語・中国語いずれも歓迎）*。
- **💡 [GitHub Discussions（質問・設定のコツ・アイデア）](https://github.com/fail-gonghack/VeloMount/discussions)** — 設定相談や機能リクエストの投票ができます。
- **🐛 [不具合報告](https://github.com/fail-gonghack/VeloMount/issues/new?template=bug_report.yml)** / **✨ [機能リクエスト](https://github.com/fail-gonghack/VeloMount/issues/new?template=feature_request.yml)** — VeloMount ダッシュボード上部の **`ご意見`** ボタン、トレイメニュー、または `VeloMount について` 画面からも直接開けます。
- **🌍 翻訳コントリビューション歓迎：** [`crates/velomount-app/locales/`](./crates/velomount-app/locales/) に JSON ファイルを 1 つ追加するだけで新しい UI 言語に対応できます。

---

## セキュリティポリシー

詳細なセキュリティ設計、TLS 検証画面の例、および非公開の脆弱性報告手順は [SECURITY.md](./SECURITY.md)（[한국어](./SECURITY.ko.md)）をご参照ください。

---

## ソースからビルドする

### 必要な環境
- Windows 10/11 x64
- Rust **`1.95+`** (`x86_64-pc-windows-msvc` + Visual Studio Build Tools、または `x86_64-pc-windows-gnullvm` + `ring` 用 LLVM-MinGW を `PATH` に設定)
- コンパイルおよびユニットテストに **WinFsp SDK や `LLVM/libclang` (`bindgen`) は不要です。**

### コマンド
```powershell
# 静的解析（警告 0 件）とユニットテスト（WinFsp 未導入環境でも実行可能）
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# リリース実行ファイルをビルド (target\release\velomount.exe)
cargo build --release --locked -p velomount-app

# 実マウント E2E セルフテスト（WinFsp 導入済み環境が必要）
.\target\release\velomount.exe --self-test 2>&1 | Out-String
cargo run -p winfsp-dl --example memfs -- --self-test
cargo run -p velomount-core --example velo_mount -- --self-test
cargo run -p velomount-core --example sftp_mount -- --self-test

# 再現可能な LAN/WAN SFTP アルゴリズムベンチマークを実行
cargo run --release -p velomount-core --example sftp_mount -- --bench --size-mib 64

# ライセンス・安全性監査、THIRD_PARTY_NOTICES.txt 更新、dist\ へパッケージ生成
.\scripts\package-release.ps1
```

---

## ライセンスとサードパーティ表記

本リポジトリのすべてのソースコードは **Apache License, Version 2.0** (`Apache-2.0`) のもとで公開されています。詳細は [LICENSE](./LICENSE) および [THIRD_PARTY_NOTICES.txt](./THIRD_PARTY_NOTICES.txt) をご覧ください。

VeloMount は WinFsp バイナリを同梱せず、ユーザーがインストールした **WinFsp** ランタイムへ実行時に動的リンク (`LoadLibraryExW`) します。WinFsp の **GPLv3 FLOSS Special Exception** に従い、以下の著作権表示を含みます：

> WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos (https://github.com/winfsp/winfsp)

**商用・プロプライエタリ製品での利用に関する注意：** VeloMount と `winfsp-dl` 自体は `Apache-2.0` ライセンスですが、WinFsp の GPLv3 FLOSS Special Exception は **条件を満たす FOSS ライセンスで配布されるソフトウェアにのみ適用** され、プロプライエタリ／クローズドソース製品との結合は明示的に除外されています。VeloMount をフォークしたり `winfsp-dl` をクローズドソース製品へ組み込んで WinFsp とリンクする場合は、WinFsp 作者から別途 **WinFsp Commercial License** を取得する必要があります。
