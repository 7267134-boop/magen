# Magen 3.7.3 Safety Guard [R21-P2-01] (SCR-20261226-23, LOW-61): Defaults to dry-run unless -Execute is explicitly supplied.
# =============================================================================
# MAGEN 3.7.3 UNIFIED — WORKSPACE & GOOGLE DRIVE HYGIENE CLEANER
# =============================================================================
# PURPOSE : Safely identifies and removes stray build artifacts, local virtual
#           environments, duplicate v1/Drive copies, temporary base64 dumps,
#           and accidental "=1" files from a Magen local or synced Drive tree.
# SAFETY  : Defaults to DRY-RUN (report only). Pass -Execute (and optionally
#           -Force to skip confirmation prompts) to actually delete items.
#           Never touches .git metadata.
# USAGE   : powershell -ExecutionPolicy Bypass -File Clean-DriveHygiene.ps1
#           powershell -ExecutionPolicy Bypass -File Clean-DriveHygiene.ps1 -Execute
#           powershell -ExecutionPolicy Bypass -File Clean-DriveHygiene.ps1 -Root "D:\Magen" -Execute -Force
# =============================================================================

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = "High")]
param(
    [string]$Root = (Split-Path -Parent $PSScriptRoot),
    [switch]$Execute,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

if (-not (Test-Path -LiteralPath $Root)) {
    throw "Target root directory does not exist: $Root"
}
$ResolvedRoot = (Resolve-Path -LiteralPath $Root).Path

Write-Host "=============================================================" -ForegroundColor Cyan
Write-Host " MAGEN 3.2 UNIFIED HYGIENE CLEANER"                                   -ForegroundColor Cyan
Write-Host " Root : $ResolvedRoot"                                        -ForegroundColor Cyan
Write-Host " Mode : $(if ($Execute) { 'EXECUTE (deleting)' } else { 'DRY-RUN (preview only)' })" -ForegroundColor Cyan
Write-Host "=============================================================" -ForegroundColor Cyan

# Directory names to remove recursively
$JunkDirNames = @(
    ".venv",
    "venv",
    ".dotnet_local",
    "bin",
    "obj",
    "__pycache__",
    ".pytest_cache"
)

# Exact or wildcard file patterns to remove
$JunkFilePatterns = @(
    "b64_*.txt",
    "=1",
    "*.v1.bak",
    "* - Copy*",
    "* (1).*",
    "* (2).*",
    "* (1)",
    "* (2)"
)

function Test-IsInsideGitDir {
    param([string]$FullPath)
    return ($FullPath -match "(^|[\\/])\.git([\\/]|$)")
}

function Get-DirectorySizeBytes {
    param([string]$Path)
    $sum = 0L
    Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $sum += $_.Length
    }
    return $sum
}

$targets = New-Object System.Collections.Generic.List[PSCustomObject]
$seenPaths = New-Object System.Collections.Generic.HashSet[string] ([System.StringComparer]::OrdinalIgnoreCase)

# 1. Collect junk directories (prune descendants once a parent dir is scheduled)
$allDirs = Get-ChildItem -LiteralPath $ResolvedRoot -Recurse -Directory -Force -ErrorAction SilentlyContinue |
    Sort-Object { $_.FullName.Length }

foreach ($dir in $allDirs) {
    if (Test-IsInsideGitDir -FullPath $dir.FullName) { continue }

    # Skip if an ancestor directory is already queued for deletion
    $covered = $false
    foreach ($queued in $seenPaths) {
        if ($dir.FullName.StartsWith($queued + [IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
            $covered = $true
            break
        }
    }
    if ($covered) { continue }

    $isJunkDir = ($JunkDirNames -contains $dir.Name) -or ($dir.Name -match " \(1\)$| \(2\)$| - Copy$")
    if ($isJunkDir) {
        [void]$seenPaths.Add($dir.FullName)
        $bytes = Get-DirectorySizeBytes -Path $dir.FullName
        $targets.Add([PSCustomObject]@{
            Kind  = "DIR"
            Path  = $dir.FullName
            Bytes = $bytes
        })
    }
}

# 2. Collect junk files not already inside a queued directory
$allFiles = Get-ChildItem -LiteralPath $ResolvedRoot -Recurse -File -Force -ErrorAction SilentlyContinue
foreach ($file in $allFiles) {
    if (Test-IsInsideGitDir -FullPath $file.FullName) { continue }

    $covered = $false
    foreach ($queued in $seenPaths) {
        if ($file.FullName.StartsWith($queued + [IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
            $covered = $true
            break
        }
    }
    if ($covered) { continue }

    $matched = $false
    foreach ($pat in $JunkFilePatterns) {
        if ($file.Name -like $pat) {
            $matched = $true
            break
        }
    }
    if ($matched) {
        [void]$seenPaths.Add($file.FullName)
        $targets.Add([PSCustomObject]@{
            Kind  = "FILE"
            Path  = $file.FullName
            Bytes = $file.Length
        })
    }
}

if ($targets.Count -eq 0) {
    Write-Host "[OK] Workspace is already clean. No hygiene targets found." -ForegroundColor Green
    exit 0
}

$totalBytes = ($targets | Measure-Object -Property Bytes -Sum).Sum
$totalMb = [Math]::Round($totalBytes / 1MB, 2)

Write-Host ""
Write-Host "Found $($targets.Count) item(s) totaling $totalMb MB:" -ForegroundColor Yellow
foreach ($t in $targets) {
    $rel = $t.Path.Substring($ResolvedRoot.Length).TrimStart('\', '/')
    $kb = [Math]::Round($t.Bytes / 1KB, 1)
    Write-Host ("  [{0,-4}] {1} ({2} KB)" -f $t.Kind, $rel, $kb)
}

if (-not $Execute) {
    Write-Host ""
    Write-Host "[DRY-RUN] No files were deleted. Re-run with -Execute to clean." -ForegroundColor Cyan
    exit 0
}

$deleted = 0
$failed = 0
foreach ($t in $targets) {
    $shouldDelete = $Force -or $PSCmdlet.ShouldProcess($t.Path, "Remove $($t.Kind)")
    if (-not $shouldDelete) { continue }

    try {
        Remove-Item -LiteralPath $t.Path -Recurse -Force -ErrorAction Stop
        $deleted++
    }
    catch {
        Write-Host "[WARN] Failed to remove '$($t.Path)': $($_.Exception.Message)" -ForegroundColor Red
        $failed++
    }
}

Write-Host ""
Write-Host "[OK] Hygiene complete: removed $deleted/$($targets.Count) item(s) (~$totalMb MB reclaimed, $failed error(s))." -ForegroundColor Green
if ($failed -gt 0) { exit 1 }
exit 0
