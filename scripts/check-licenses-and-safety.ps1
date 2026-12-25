# Copyright 2026 VeloMount Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Verifies VeloMount hard constraints (permissive-only dependency licenses, zero WinFsp SDK
# vendoring, `#![forbid(unsafe_code)]` in velomount-core & examples, mandatory WinFsp FLOSS
# Special Exception notices) and optionally generates `THIRD_PARTY_NOTICES.txt`.

[CmdletBinding()]
param(
    [string]$WriteNotices = "",
    [switch]$SkipDocNoticeCheck
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RepoRoot

$WinFspNotice = "WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos (https://github.com/winfsp/winfsp)"

$PermissiveLicenses = @(
    "0BSD",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-1-Clause",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSL-1.0",
    "CC0-1.0",
    "CDLA-Permissive-2.0",
    "ISC",
    "MIT",
    "MIT-0",
    "OpenSSL",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "Unlicense",
    "Zlib"
)

$BannedCrateNames = @(
    "winfsp",
    "winfsp-sys",
    "winfsp_wrs"
)

function Test-PermissiveSpdx {
    param([string]$Expr)

    if ([string]::IsNullOrWhiteSpace($Expr)) {
        return $false
    }

    # Normalize legacy Cargo slash syntax (e.g. "MIT/Apache-2.0") to SPDX OR
    $normalized = $Expr -replace "/", " OR "

    # Split top-level AND clauses; every AND clause must be satisfiable by >= 1 permissive OR branch.
    $andClauses = [regex]::Split($normalized, "\s+AND\s+")
    foreach ($clause in $andClauses) {
        $cleanClause = ($clause -replace "[\(\)]", "").Trim()
        $orBranches = [regex]::Split($cleanClause, "\s+OR\s+")
        $clauseSatisfied = $false
        foreach ($branch in $orBranches) {
            $id = $branch.Trim()
            if ($PermissiveLicenses -contains $id) {
                $clauseSatisfied = $true
                break
            }
        }
        if (-not $clauseSatisfied) {
            return $false
        }
    }
    return $true
}

$failures = New-Object System.Collections.Generic.List[string]

Write-Host "[1/4] Checking #![forbid(unsafe_code)] invariants..."
$forbidTargets = New-Object System.Collections.Generic.List[string]
$forbidTargets.Add((Join-Path $RepoRoot "crates\velomount-core\src\lib.rs"))
Get-ChildItem -Path (Join-Path $RepoRoot "crates") -Recurse -Filter "*.rs" |
    Where-Object { $_.FullName -match "\\examples\\" } |
    ForEach-Object { $forbidTargets.Add($_.FullName) }

foreach ($file in $forbidTargets) {
    $content = Get-Content -Path $file -Raw -Encoding UTF8
    if ($content -notmatch '(?m)^\s*#!\[forbid\(unsafe_code\)\]') {
        $failures.Add("Missing #![forbid(unsafe_code)] in $file")
    }
}

Write-Host "[2/4] Checking for forbidden vendored WinFsp SDK artifacts..."
$forbiddenFiles = Get-ChildItem -Path $RepoRoot -Recurse -File | Where-Object {
    $rel = $_.FullName.Substring($RepoRoot.Length).TrimStart('\')
    if ($rel -match '^(target|dist|\.git)(\\|$)') {
        return $false
    }
    return ($_.Name -match '(?i)^winfsp.*\.(h|lib|dll|msi)$') -or ($_.Extension -in @('.lib', '.dll', '.msi'))
}
foreach ($ff in $forbiddenFiles) {
    $failures.Add("Forbidden binary/SDK artifact tracked in repository: $($ff.FullName)")
}

Write-Host "[3/4] Checking mandatory WinFsp FLOSS Special Exception copyright notices..."
$noticeTargets = New-Object System.Collections.Generic.List[string]
$noticeTargets.Add((Join-Path $RepoRoot "crates\velomount-app\src\about_wnd.rs"))
if (-not $SkipDocNoticeCheck) {
    foreach ($docName in @("README.md", "README.ko.md", "crates\winfsp-dl\README.md")) {
        $p = Join-Path $RepoRoot $docName
        if (Test-Path $p) {
            $noticeTargets.Add($p)
        } else {
            $failures.Add("Required documentation file missing: $docName")
        }
    }
}
foreach ($nt in $noticeTargets) {
    $raw = Get-Content -Path $nt -Raw -Encoding UTF8
    if (-not $raw.Contains($WinFspNotice)) {
        $failures.Add("Missing mandatory WinFsp FLOSS copyright notice in $nt")
    }
}

Write-Host "[4/4] Auditing Cargo.lock dependency licenses via cargo metadata --locked..."
$metaJson = cargo metadata --format-version 1 --locked
if ($LASTEXITCODE -ne 0) {
    throw "cargo metadata failed with exit code $LASTEXITCODE"
}
$meta = $metaJson | ConvertFrom-Json
$externalPkgs = @(
    $meta.packages |
        Where-Object { $null -ne $_.source } |
        Sort-Object -Property name, version
)

foreach ($pkg in $externalPkgs) {
    if ($BannedCrateNames -contains $pkg.name) {
        $failures.Add("Forbidden copyleft WinFsp crate detected: $($pkg.name) $($pkg.version)")
        continue
    }
    $lic = [string]$pkg.license
    if (-not (Test-PermissiveSpdx -Expr $lic)) {
        $failures.Add("Non-permissive or unverified license on $($pkg.name) $($pkg.version): '$lic'")
    }
}

if ($failures.Count -gt 0) {
    Write-Error ("License & safety audit FAILED:`n - " + ($failures -join "`n - "))
    exit 1
}

Write-Host "Audit PASSED: $($externalPkgs.Count) external crates verified (0 copyleft, 0 vendored SDK files, all safety/FLOSS invariants intact)."

if (-not [string]::IsNullOrWhiteSpace($WriteNotices)) {
    $outPath = if ([System.IO.Path]::IsPathRooted($WriteNotices)) {
        $WriteNotices
    } else {
        Join-Path $RepoRoot $WriteNotices
    }

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("VeloMount Third-Party Notices & Open-Source Licenses")
    [void]$sb.AppendLine("====================================================")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("VeloMount and winfsp-dl are licensed under the Apache License, Version 2.0.")
    [void]$sb.AppendLine("See LICENSE for the full Apache-2.0 license text.")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("1. Runtime Dynamically Loaded Dependency (WinFsp FLOSS Special Exception)")
    [void]$sb.AppendLine("-------------------------------------------------------------------------")
    [void]$sb.AppendLine("VeloMount dynamically loads the user-installed WinFsp runtime DLL at run time")
    [void]$sb.AppendLine("(LoadLibraryExW) and does NOT bundle WinFsp binaries or SDK files.")
    [void]$sb.AppendLine("In accordance with the WinFsp GPLv3 FLOSS Special Exception:")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("  $WinFspNotice")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("2. Rust Crate Dependencies ($($externalPkgs.Count) crates from Cargo.lock)")
    [void]$sb.AppendLine("-------------------------------------------------------------------------")
    [void]$sb.AppendLine("All resolved Rust dependencies are used under permissive open-source licenses")
    [void]$sb.AppendLine("(Apache-2.0 / MIT / BSD / ISC / Zlib / Unicode-3.0 / CC0-1.0 / Unlicense / BSL-1.0).")
    [void]$sb.AppendLine("")

    foreach ($pkg in $externalPkgs) {
        $repoInfo = if (-not [string]::IsNullOrWhiteSpace($pkg.repository)) {
            $pkg.repository
        } elseif (-not [string]::IsNullOrWhiteSpace($pkg.homepage)) {
            $pkg.homepage
        } else {
            "https://crates.io/crates/$($pkg.name)"
        }
        [void]$sb.AppendLine(("{0,-38} {1,-14} {2,-48} {3}" -f $pkg.name, $pkg.version, $pkg.license, $repoInfo))
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($outPath, $sb.ToString(), $utf8NoBom)
    Write-Host "Generated $outPath ($($externalPkgs.Count) external crate notices + WinFsp FLOSS notice)."
}
