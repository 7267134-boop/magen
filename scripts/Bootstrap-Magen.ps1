<#
.SYNOPSIS
    Magen 3.7.3 Unified — One-Click Zero-Driver Bootstrap (Sandbox/Dev VM).
.DESCRIPTION
    Fixes QA-21 [R21-P1-02] (HIGH-11) & SCR-20261226-23 (INFO-11):
      - Upgraded branding and target checks to Magen 3.7.3 Unified (.NET 10 LTS x64).
      - WinDivert64.sys is strictly OPTIONAL (consumer default is Zero-Driver WfpAndSystemProxy).
      - Validates canonical artifacts (modesty-calibration-0-100.json, sni-bypass-il.json, trust-policy.json)
        and builds + stages via build.ps1.
#>
[CmdletBinding()]
param(
    [switch]$IncludeOptionalWinDivert,
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

Write-Host "== Magen 3.7.3 Unified — Zero-Driver Bootstrap (.NET 10 LTS x64) ==" -ForegroundColor Cyan

# 1. Verify .NET 10 SDK
$dotnetVer = (& dotnet --version 2>$null)
if (-not $dotnetVer -or -not $dotnetVer.StartsWith('10.')) {
    throw "Magen 3.7.3 Unified requires .NET 10 LTS SDK (detected: '$dotnetVer')."
}
Write-Host "[OK] .NET SDK $dotnetVer detected." -ForegroundColor Green

# 2. Verify canonical artifacts
$requiredArtifacts = @(
    'artifacts\modesty-calibration-0-100.json',
    'artifacts\sni-bypass-il.json',
    'artifacts\trust-policy.json',
    'ui\index.html',
    'ui\app.js',
    'ui\styles.css'
)
foreach ($rel in $requiredArtifacts) {
    $full = Join-Path $root $rel
    if (-not (Test-Path $full)) {
        throw "Missing required Magen 3.2 artifact: $rel"
    }
}
Write-Host "[OK] All canonical Magen 3.2 artifacts and unified UI files verified." -ForegroundColor Green

# 3. Optional Enterprise WinDivert check (never blocks Zero-Driver consumer bootstrap)
if ($IncludeOptionalWinDivert) {
    $wdPath = Join-Path $root 'src\Drivers\WinDivert64.sys'
    if (Test-Path $wdPath) {
        Write-Host "[OK] Optional Enterprise WinDivert64.sys present." -ForegroundColor Green
    } else {
        Write-Host "[WARN] -IncludeOptionalWinDivert specified, but src\Drivers\WinDivert64.sys is absent. Falling back to WfpAndSystemProxy." -ForegroundColor Yellow
    }
} else {
    Write-Host "[OK] Zero-Driver WfpAndSystemProxy mode active (WinDivert not required)." -ForegroundColor Green
}

# 4. Build Release|x64
if (-not $SkipBuild) {
    & (Join-Path $root 'build.ps1') build Release
    if ($LASTEXITCODE -ne 0) { throw "Build failed with exit code $LASTEXITCODE." }
}

Write-Host "== Magen 3.2 Unified Bootstrap Complete ==" -ForegroundColor Cyan
