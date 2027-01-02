; Copyright 2026 VeloMount Contributors
; SPDX-License-Identifier: Apache-2.0
;
; Inno Setup 6 installer script for VeloMount (Windows x64).
; - Installs per-user (%LOCALAPPDATA%\Programs\VeloMount) by default without requiring UAC admin
;   privileges, while allowing system-wide installation via the privileges dialog.
; - Never bundles WinFsp binaries; checks HKLM\SOFTWARE\{WOW6432Node\}WinFsp and offers to open
;   the official WinFsp release page if WinFsp is not yet installed.

#ifndef MyAppVersion
  #define MyAppVersion "0.1.11"
#endif

#ifndef MyStageDir
  #define MyStageDir "..\target\release"
#endif

#ifndef MyOutDir
  #define MyOutDir "..\dist"
#endif

[Setup]
AppId={{8D6B5E3F-2F1E-4D6D-9B9A-6E7C3F8C2A10}
AppName=VeloMount
AppVersion={#MyAppVersion}
AppVerName=VeloMount {#MyAppVersion}
AppPublisher=VeloMount Contributors
AppPublisherURL=https://github.com/fail-gonghack/VeloMount
AppSupportURL=https://github.com/fail-gonghack/VeloMount/issues
AppUpdatesURL=https://github.com/fail-gonghack/VeloMount/releases
DefaultDirName={autopf}\VeloMount
DefaultGroupName=VeloMount
AllowNoIcons=yes
LicenseFile=..\LICENSE
OutputDir={#MyOutDir}
OutputBaseFilename=velomount-v{#MyAppVersion}-windows-x64-setup
#ifdef MyIconPath
  #if FileExists(MyIconPath)
SetupIconFile={#MyIconPath}
  #endif
#endif
UninstallDisplayIcon={app}\velomount.exe
UninstallDisplayName=VeloMount
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
MinVersion=10.0.17763
DisableProgramGroupPage=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
#if FileExists(CompilerPath + "Languages\Korean.isl")
Name: "korean"; MessagesFile: "compiler:Languages\Korean.isl"
#endif
#if FileExists(CompilerPath + "Languages\Japanese.isl")
Name: "japanese"; MessagesFile: "compiler:Languages\Japanese.isl"
#endif
#if FileExists(CompilerPath + "Languages\ChineseSimplified.isl")
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"
#endif
#if FileExists(CompilerPath + "Languages\ChineseTraditional.isl")
Name: "chinesetraditional"; MessagesFile: "compiler:Languages\ChineseTraditional.isl"
#endif

[CustomMessages]
english.AutoStartTask=Start VeloMount automatically when Windows starts
english.DesktopIconTask=Create a &desktop shortcut
english.LaunchAfterInstall=Launch VeloMount now
english.WinFspMissingTitle=WinFsp Runtime Required
english.WinFspMissingBody=VeloMount requires the WinFsp filesystem runtime to mount drives, and WinFsp was not detected on this PC.%n%nYou can install it via winget (`winget install -e --id WinFsp.WinFsp`) or from https://winfsp.dev/rel/.%n%nOpen the official WinFsp download page in your browser now?
#if FileExists(CompilerPath + "Languages\Korean.isl")
korean.AutoStartTask=Windows 시작 시 VeloMount 자동 실행
korean.DesktopIconTask=바탕 화면에 바로 가기 만들기(&D)
korean.LaunchAfterInstall=지금 VeloMount 실행
korean.WinFspMissingTitle=WinFsp 런타임 설치 필요
korean.WinFspMissingBody=VeloMount로 원격 드라이브를 마운트하려면 WinFsp 런타임이 필요하지만, 이 PC에서 WinFsp가 감지되지 않았습니다.%n%n터미널에서 `winget install -e --id WinFsp.WinFsp`로 설치하거나 공식 페이지(https://winfsp.dev/rel/)에서 설치할 수 있습니다.%n%n지금 공식 WinFsp 다운로드 페이지를 브라우저로 열까요?
#endif
#if FileExists(CompilerPath + "Languages\Japanese.isl")
japanese.AutoStartTask=Windows 起動時に VeloMount を自動起動する
japanese.DesktopIconTask=デスクトップにショートカットを作成する(&D)
japanese.LaunchAfterInstall=今すぐ VeloMount を起動する
japanese.WinFspMissingTitle=WinFsp ランタイムのインストールが必要
japanese.WinFspMissingBody=VeloMount でリモートドライブをマウントするには WinFsp ランタイムが必要ですが、この PC では検出されませんでした。%n%nターミナルから `winget install -e --id WinFsp.WinFsp` で導入するか、公式ページ (https://winfsp.dev/rel/) からインストールできます。%n%n今すぐブラウザーで WinFsp 公式ダウンロードページを開きますか？
#endif
#if FileExists(CompilerPath + "Languages\ChineseSimplified.isl")
chinesesimplified.AutoStartTask=随 Windows 启动自动运行 VeloMount
chinesesimplified.DesktopIconTask=创建桌面快捷方式(&D)
chinesesimplified.LaunchAfterInstall=立即启动 VeloMount
chinesesimplified.WinFspMissingTitle=需要安装 WinFsp 运行库
chinesesimplified.WinFspMissingBody=VeloMount 需要 WinFsp 运行库才能挂载远程驱动器，但当前电脑尚未检测到 WinFsp。%n%n您可通过终端运行 `winget install -e --id WinFsp.WinFsp` 或前往官方页面 (https://winfsp.dev/rel/) 安装。%n%n是否立即在浏览器中打开 WinFsp 官方下载页？
#endif
#if FileExists(CompilerPath + "Languages\ChineseTraditional.isl")
chinesetraditional.AutoStartTask=隨 Windows 啟動自動執行 VeloMount
chinesetraditional.DesktopIconTask=建立桌面捷徑(&D)
chinesetraditional.LaunchAfterInstall=立即啟動 VeloMount
chinesetraditional.WinFspMissingTitle=需要安裝 WinFsp 執行階段
chinesetraditional.WinFspMissingBody=VeloMount 需要 WinFsp 執行階段才能掛載遠端磁碟機，但在此電腦上未偵測到 WinFsp。%n%n您可透過終端機執行 `winget install -e --id WinFsp.WinFsp` 或前往官方頁面 (https://winfsp.dev/rel/) 安裝。%n%n是否立即在瀏覽器中開啟 WinFsp 官方下載頁面？
#endif

[Tasks]
Name: "desktopicon"; Description: "{cm:DesktopIconTask}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
Name: "autostart"; Description: "{cm:AutoStartTask}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#MyStageDir}\velomount.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\THIRD_PARTY_NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.ko.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.ja.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.zh-CN.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.zh-TW.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\CHANGELOG.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\docs\shared-file-locking.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\docs\shared-file-locking.ko.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\docs\ssd-block-cache.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\docs\ssd-block-cache.ko.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\docs\cloud-drive-setup.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\docs\cloud-drive-setup.ko.md"; DestDir: "{app}\docs"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\VeloMount"; Filename: "{app}\velomount.exe"
Name: "{autodesktop}\VeloMount"; Filename: "{app}\velomount.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "VeloMount"; ValueData: """{app}\velomount.exe"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\velomount.exe"; Description: "{cm:LaunchAfterInstall}"; Flags: nowait postinstall skipifsilent

[Code]
function IsWinFspInstalled(): Boolean;
var
  InstallDir: String;
begin
  Result :=
    (RegQueryStringValue(HKLM32, 'SOFTWARE\WinFsp', 'InstallDir', InstallDir) and (InstallDir <> '')) or
    (RegQueryStringValue(HKLM64, 'SOFTWARE\WinFsp', 'InstallDir', InstallDir) and (InstallDir <> ''));
end;

procedure GracefullyStopRunningVeloMount(const ExePath: String);
var
  ResultCode: Integer;
begin
  if FileExists(ExePath) then
  begin
    Exec(ExePath, '--quit', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
    Sleep(500);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  GracefullyStopRunningVeloMount(ExpandConstant('{app}\velomount.exe'));
  Result := '';
end;

function InitializeUninstall(): Boolean;
begin
  GracefullyStopRunningVeloMount(ExpandConstant('{app}\velomount.exe'));
  Result := True;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ErrorCode: Integer;
begin
  if (CurStep = ssPostInstall) and (not WizardSilent) and (not IsWinFspInstalled()) then
  begin
    if MsgBox(CustomMessage('WinFspMissingBody'), mbInformation, MB_YESNO) = IDYES then
    begin
      ShellExec('open', 'https://winfsp.dev/rel/', '', '', SW_SHOWNORMAL, ewNoWait, ErrorCode);
    end;
  end;
end;
