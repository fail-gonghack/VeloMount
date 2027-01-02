# Copyright 2026 VeloMount Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Packages VeloMount release artifacts for Windows x64:
#   1. Portable ZIP:   dist\velomount-v<version>-windows-x64-portable.zip
#   2. Installer EXE:  dist\velomount-v<version>-windows-x64-setup.exe (when Inno Setup iscc.exe is available)
#   3. Checksums:      dist\SHA256SUMS.txt

[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$OutDir = "dist",
    [switch]$SkipBuild,
    [switch]$RequireInstaller
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

# 1. Resolve version from workspace Cargo.toml if not passed explicitly
if ([string]::IsNullOrWhiteSpace($Version)) {
    $cargoToml = Get-Content -Path (Join-Path $RepoRoot "Cargo.toml") -Raw -Encoding UTF8
    if ($cargoToml -match '(?ms)\[workspace\.package\].*?version\s*=\s*"([^"]+)"') {
        $Version = $Matches[1]
    } else {
        throw "Could not determine workspace version from Cargo.toml"
    }
}
$Version = $Version.TrimStart('v')
Write-Host "=== Packaging VeloMount v$Version (windows-x64) ==="

# 2. Audit licenses/safety and regenerate THIRD_PARTY_NOTICES.txt
$noticesPath = Join-Path $RepoRoot "THIRD_PARTY_NOTICES.txt"
& (Join-Path $PSScriptRoot "check-licenses-and-safety.ps1") -WriteNotices $noticesPath
if ($LASTEXITCODE -ne 0) {
    throw "License and safety audit failed"
}

# 3. Build release velomount.exe unless caller already built it
if (-not $SkipBuild) {
    Write-Host "Building velomount-app (--release --locked)..."
    cargo build --release --locked -p velomount-app
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --release -p velomount-app failed"
    }
}

$exePath = Join-Path $RepoRoot "target\release\velomount.exe"
if (-not (Test-Path $exePath)) {
    throw "Release binary not found at $exePath"
}

# 4. Prepare output directory and portable ZIP staging directory
$outAbs = if ([System.IO.Path]::IsPathRooted($OutDir)) {
    $OutDir
} else {
    Join-Path $RepoRoot $OutDir
}
New-Item -ItemType Directory -Force -Path $outAbs | Out-Null

$stageDir = Join-Path $outAbs "stage-portable"
if (Test-Path $stageDir) {
    Remove-Item -Path $stageDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

$bundleFiles = @(
    @{ Src = $exePath; Dst = "velomount.exe" },
    @{ Src = (Join-Path $RepoRoot "LICENSE"); Dst = "LICENSE" },
    @{ Src = $noticesPath; Dst = "THIRD_PARTY_NOTICES.txt" },
    @{ Src = (Join-Path $RepoRoot "README.md"); Dst = "README.md" },
    @{ Src = (Join-Path $RepoRoot "README.ko.md"); Dst = "README.ko.md" },
    @{ Src = (Join-Path $RepoRoot "README.ja.md"); Dst = "README.ja.md" },
    @{ Src = (Join-Path $RepoRoot "README.zh-CN.md"); Dst = "README.zh-CN.md" },
    @{ Src = (Join-Path $RepoRoot "README.zh-TW.md"); Dst = "README.zh-TW.md" },
    @{ Src = (Join-Path $RepoRoot "CHANGELOG.md"); Dst = "CHANGELOG.md" },
    @{ Src = (Join-Path $RepoRoot "docs\shared-file-locking.md"); Dst = "docs\shared-file-locking.md" },
    @{ Src = (Join-Path $RepoRoot "docs\shared-file-locking.ko.md"); Dst = "docs\shared-file-locking.ko.md" },
    @{ Src = (Join-Path $RepoRoot "docs\ssd-block-cache.md"); Dst = "docs\ssd-block-cache.md" },
    @{ Src = (Join-Path $RepoRoot "docs\ssd-block-cache.ko.md"); Dst = "docs\ssd-block-cache.ko.md" },
    @{ Src = (Join-Path $RepoRoot "docs\cloud-drive-setup.md"); Dst = "docs\cloud-drive-setup.md" },
    @{ Src = (Join-Path $RepoRoot "docs\cloud-drive-setup.ko.md"); Dst = "docs\cloud-drive-setup.ko.md" }
)
foreach ($item in $bundleFiles) {
    if (-not (Test-Path $item.Src)) {
        throw "Required package file missing: $($item.Src)"
    }
    $dstPath = Join-Path $stageDir $item.Dst
    $dstParent = Split-Path -Path $dstPath -Parent
    if (-not (Test-Path $dstParent)) {
        New-Item -ItemType Directory -Force -Path $dstParent | Out-Null
    }
    Copy-Item -Path $item.Src -Destination $dstPath -Force
}

$zipName = "velomount-v$Version-windows-x64-portable.zip"
$zipPath = Join-Path $outAbs $zipName
if (Test-Path $zipPath) {
    Remove-Item -Path $zipPath -Force
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    $stageDir,
    $zipPath,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $false
)
Write-Host "Created portable ZIP: $zipPath ($([math]::Round((Get-Item $zipPath).Length / 1MB, 2)) MiB)"

$artifacts = New-Object System.Collections.Generic.List[string]
$artifacts.Add($zipPath)

# 5. Locate build.rs-generated velomount.ico (optional) and build Inno Setup installer if iscc.exe exists
$icoOut = Join-Path $outAbs "velomount.ico"
$generatedIco = Get-ChildItem -Path (Join-Path $RepoRoot "target\release\build") -Filter "velomount.ico" -Recurse -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1
if ($null -ne $generatedIco) {
    Copy-Item -Path $generatedIco.FullName -Destination $icoOut -Force
}

$iscc = $null
$cmdIscc = Get-Command "iscc.exe" -ErrorAction SilentlyContinue
if ($null -ne $cmdIscc) {
    $iscc = $cmdIscc.Source
} else {
    foreach ($cand in @(
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe"
    )) {
        if (Test-Path $cand) {
            $iscc = $cand
            break
        }
    }
}

if ($null -ne $iscc) {
    $issPath = Join-Path $RepoRoot "packaging\velomount.iss"
    $isccArgs = @(
        "/DMyAppVersion=$Version",
        "/DMyStageDir=$stageDir",
        "/DMyOutDir=$outAbs"
    )
    if (Test-Path $icoOut) {
        $isccArgs += "/DMyIconPath=$icoOut"
    }
    $isccArgs += $issPath

    Write-Host "Building Inno Setup installer via $iscc..."
    & $iscc @isccArgs
    if ($LASTEXITCODE -ne 0) {
        throw "ISCC.exe failed with exit code $LASTEXITCODE"
    }
    $setupPath = Join-Path $outAbs "velomount-v$Version-windows-x64-setup.exe"
    if (-not (Test-Path $setupPath)) {
        throw "Expected installer output missing: $setupPath"
    }
    $artifacts.Add($setupPath)
    Write-Host "Created installer: $setupPath ($([math]::Round((Get-Item $setupPath).Length / 1MB, 2)) MiB)"
} elseif ($RequireInstaller) {
    throw "Inno Setup (iscc.exe) not found, but -RequireInstaller was specified."
} else {
    Write-Host "Inno Setup (iscc.exe) not installed locally; skipped .exe installer build (portable ZIP ready)."
}

# 6. Clean staging temp dir and emit standard SHA256SUMS.txt
Remove-Item -Path $stageDir -Recurse -Force
if (Test-Path $icoOut) {
    Remove-Item -Path $icoOut -Force
}

$sumLines = New-Object System.Collections.Generic.List[string]
foreach ($art in $artifacts) {
    $hash = (Get-FileHash -Path $art -Algorithm SHA256).Hash.ToLowerInvariant()
    $name = [System.IO.Path]::GetFileName($art)
    $sumLines.Add("$hash  $name")
}
$sumPath = Join-Path $outAbs "SHA256SUMS.txt"
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($sumPath, ($sumLines -join "`n") + "`n", $utf8NoBom)
Write-Host "Wrote checksums: $sumPath"
Get-Content $sumPath
