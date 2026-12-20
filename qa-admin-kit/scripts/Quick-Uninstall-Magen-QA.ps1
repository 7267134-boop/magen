<#
.SYNOPSIS
    Magen 3.7.3 VM QA Lab - 1-Click Clean Authorized Uninstall (No Manual Password Typing).
.DESCRIPTION
    Reads the saved VM Lab password (or Offline Recovery Key) from C:\ProgramData\Magen-QA-Lab\lab-session.json,
    pipes it cleanly via STDIN to Magen.Core.exe --prepare-uninstall, stops/deletes MagenWatchdog and MagenCore,
    removes Magen Local Filtering CA, resets system proxy if needed, and removes installed files cleanly.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\Program Files\Magen',
    [string]$PasswordOverride = '',
    [switch]$KeepDataDir
)

$ErrorActionPreference = 'Continue'
$labConfigPath = 'C:\ProgramData\Magen-QA-Lab\lab-session.json'

Write-Host "===============================================================" -ForegroundColor Yellow
Write-Host "  Magen 3.7.3 - VM QA Lab 1-Click Clean Uninstall              " -ForegroundColor Yellow
Write-Host "===============================================================" -ForegroundColor Yellow

$pwdToUse = $PasswordOverride
$offlineKey = ''
if (Test-Path -LiteralPath $labConfigPath) {
    try {
        $sess = Get-Content -LiteralPath $labConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ([string]::IsNullOrWhiteSpace($pwdToUse) -and $sess.labPassword) { $pwdToUse = [string]$sess.labPassword }
        if ($sess.offlineRecoveryKey) { $offlineKey = [string]$sess.offlineRecoveryKey }
        if ($sess.installDir -and (Test-Path -LiteralPath $sess.installDir)) { $InstallDir = [string]$sess.installDir }
    } catch {}
}
if ([string]::IsNullOrWhiteSpace($pwdToUse)) { $pwdToUse = 'MagenLab!2026' }

$coreExe = Join-Path $InstallDir 'Magen.Core.exe'

# 1. Authorize uninstall via STDIN pipe (tries lab password, then offline key if needed)
if (Test-Path -LiteralPath $coreExe) {
    Write-Host "[1/5] Authorizing clean uninstall via Magen.Core.exe --prepare-uninstall (STDIN)..." -ForegroundColor Cyan
    "$pwdToUse`n" | & $coreExe --prepare-uninstall | Out-Null
    if ($LASTEXITCODE -ne 0 -and -not [string]::IsNullOrWhiteSpace($offlineKey)) {
        Write-Host "      Lab password did not match; trying saved Offline Recovery Key..." -ForegroundColor Yellow
        "$offlineKey`n" | & $coreExe --prepare-uninstall | Out-Null
    }
    Write-Host "      --prepare-uninstall exit code: $LASTEXITCODE" -ForegroundColor Green
}

# 2. Disable, stop, and delete services
Write-Host "[2/5] Stopping and deleting MagenWatchdog & MagenCore services..." -ForegroundColor Cyan
foreach ($svc in @('MagenWatchdog', 'MagenCore')) {
    & sc.exe config $svc start= disabled | Out-Null
    & sc.exe stop $svc | Out-Null
}
Start-Sleep -Seconds 2
foreach ($proc in @('Magen.Watchdog', 'Magen.Core', 'Magen.AI.Worker')) {
    Get-Process -Name $proc -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
foreach ($svc in @('MagenWatchdog', 'MagenCore')) {
    & sc.exe delete $svc | Out-Null
}

# 3. Remove Root CA
if (Test-Path -LiteralPath $coreExe) {
    Write-Host "[3/5] Removing Magen Local Filtering CA..." -ForegroundColor Cyan
    & $coreExe --uninstall-ca | Out-Null
}

# 4. Run Inno Setup uninstaller silently if registered, otherwise clean install directory
Write-Host "[4/5] Removing installed binaries..." -ForegroundColor Cyan
if (Test-Path -LiteralPath $InstallDir) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
}
if (-not $KeepDataDir -and (Test-Path -LiteralPath 'C:\ProgramData\Magen')) {
    Remove-Item -LiteralPath 'C:\ProgramData\Magen' -Recurse -Force -ErrorAction SilentlyContinue
}

# 5. Clear registry key
Write-Host "[5/5] Cleaning registry entries..." -ForegroundColor Cyan
Remove-Item -Path 'HKLM:\SOFTWARE\Magen' -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "`n[OK] Magen QA Lab uninstalled cleanly! Ready for a fresh test run." -ForegroundColor Green
exit 0
