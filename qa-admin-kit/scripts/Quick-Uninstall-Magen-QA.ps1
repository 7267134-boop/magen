<#
.SYNOPSIS
    Magen 3.7.3 VM QA Lab - 1-Click Clean Authorized Uninstall (Fail-Closed + Proxy Rescue + Full Cleanup).
.DESCRIPTION
    Wave 09 (HIGH-81, HIGH-79 / SCR-20261222-09):
    - Reads DPAPI-protected lab credentials from $env:LOCALAPPDATA\Magen-QA-Lab\lab-session.dpapi.json.
    - Pipes credentials via STDIN to Magen.Core.exe --prepare-uninstall and FAILS CLOSED (exits non-zero)
      if authorization fails ($LASTEXITCODE -ne 0) — never bypasses uninstall authentication!
    - Resets WinINET System Proxy (ProxyEnable=0, removes ProxyServer) across HKCU and all
      HKEY_USERS\S-1-5-21-* user hives + triggers WinINet refresh so users never lose internet.
    - Runs Inno Setup uninstaller (unins000.exe) if registered, resets locked ACLs on ProgramData\Magen,
      and removes QA lab session secret files cleanly.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\Program Files\Magen',
    [string]$PasswordOverride = '',
    [switch]$KeepDataDir
)

$ErrorActionPreference = 'Continue'
Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue

$labDataDir = Join-Path $env:LOCALAPPDATA 'Magen-QA-Lab'
$labConfigPath = Join-Path $labDataDir 'lab-session.dpapi.json'
$legacyLabDir = 'C:\ProgramData\Magen-QA-Lab'
$dpapiEntropy = [System.Text.Encoding]::UTF8.GetBytes('Magen-QA-Lab-Session-v3.7.3')

function Unprotect-LabSecret([string]$ProtectedB64) {
    if ([string]::IsNullOrWhiteSpace($ProtectedB64)) { return '' }
    try {
        $enc = [Convert]::FromBase64String($ProtectedB64)
        $raw = [System.Security.Cryptography.ProtectedData]::Unprotect(
            $enc, $dpapiEntropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        return [System.Text.Encoding]::UTF8.GetString($raw)
    } catch {
        return ''
    }
}

function Reset-SystemProxyAllUsers {
    $subKey = 'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    $hives = New-Object System.Collections.Generic.List[string]
    $hives.Add("HKCU:\$subKey")
    try {
        $hku = [Microsoft.Win32.Registry]::Users
        foreach ($sid in $hku.GetSubKeyNames()) {
            if ($sid -match '^S-1-5-21-' -and $sid -notmatch '_Classes$') {
                $hives.Add("Registry::HKEY_USERS\$sid\$subKey")
            }
        }
    } catch {}

    foreach ($path in $hives) {
        if (Test-Path -LiteralPath $path) {
            try {
                Set-ItemProperty -LiteralPath $path -Name ProxyEnable -Value 0 -ErrorAction SilentlyContinue
                Remove-ItemProperty -LiteralPath $path -Name ProxyServer -ErrorAction SilentlyContinue
            } catch {}
        }
    }

    # Broadcast WinINet settings change so browsers immediately drop 127.0.0.1:8080
    try {
        $sig = @'
using System;
using System.Runtime.InteropServices;
public static class MagenWinInetRefresh {
    [DllImport("wininet.dll", SetLastError = true)]
    public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
    public static void Refresh() {
        InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0);
        InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0);
    }
}
'@
        if (-not ([System.Management.Automation.PSTypeName]'MagenWinInetRefresh').Type) {
            Add-Type -TypeDefinition $sig -ErrorAction SilentlyContinue
        }
        [MagenWinInetRefresh]::Refresh()
    } catch {}
}

Write-Host "===============================================================" -ForegroundColor Yellow
Write-Host "  Magen 3.7.3 - VM QA Lab 1-Click Clean Uninstall              " -ForegroundColor Yellow
Write-Host "===============================================================" -ForegroundColor Yellow

$pwdToUse = $PasswordOverride
$offlineKey = ''
if (Test-Path -LiteralPath $labConfigPath) {
    try {
        $sess = Get-Content -LiteralPath $labConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ([string]::IsNullOrWhiteSpace($pwdToUse) -and $sess.labPasswordProtected) {
            $pwdToUse = Unprotect-LabSecret ([string]$sess.labPasswordProtected)
        }
        if ($sess.offlineRecoveryKeyProtected) {
            $offlineKey = Unprotect-LabSecret ([string]$sess.offlineRecoveryKeyProtected)
        }
        # What/How/Why (SCR-20261226-23, LOW-54): Preserve explicit -InstallDir passed by caller instead of overwriting from session file.
        if (-not $PSBoundParameters.ContainsKey('InstallDir') -and $sess.installDir -and (Test-Path -LiteralPath $sess.installDir)) {
            $InstallDir = [string]$sess.installDir
        }
    } catch {}
}

$coreExe = Join-Path $InstallDir 'Magen.Core.exe'
if (-not (Test-Path -LiteralPath $coreExe)) {
    # SCR-20261222-09 (RED-2): Resolve Magen.Core.exe from service ImagePath if -InstallDir differs; fail closed if service exists without executable.
    try {
        $svcReg = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\MagenCore' -Name ImagePath -ErrorAction SilentlyContinue
        if ($svcReg -and $svcReg.ImagePath) {
            $resolvedExe = ([string]$svcReg.ImagePath).Trim().Trim('"') -replace '\s+--.*$', ''
            if (Test-Path -LiteralPath $resolvedExe) { $coreExe = $resolvedExe }
        }
    } catch {}
    $hasActiveSvc = (Get-Service -Name 'MagenCore' -ErrorAction SilentlyContinue) -or (Get-Service -Name 'MagenWatchdog' -ErrorAction SilentlyContinue)
    if ($hasActiveSvc -and -not (Test-Path -LiteralPath $coreExe)) {
        Write-Error "[ABORT] Magen service is installed but Magen.Core.exe could not be located for --prepare-uninstall authorization."
        exit 6
    }
}

# 1. Authorize uninstall via STDIN pipe — FAIL-CLOSED on non-zero exit code (HIGH-81 / SCR-20261222-09)
if (Test-Path -LiteralPath $coreExe) {
    if ([string]::IsNullOrWhiteSpace($pwdToUse) -and [string]::IsNullOrWhiteSpace($offlineKey)) {
        Write-Error "[ABORT] No uninstall password or offline recovery key available. Provide -PasswordOverride."
        exit 5
    }
    Write-Host "[1/6] Authorizing clean uninstall via Magen.Core.exe --prepare-uninstall (STDIN)..." -ForegroundColor Cyan
    $authEc = 1
    if (-not [string]::IsNullOrWhiteSpace($pwdToUse)) {
        "$pwdToUse`n" | & $coreExe --prepare-uninstall | Out-Null
        $authEc = $LASTEXITCODE
    }
    if ($authEc -ne 0 -and -not [string]::IsNullOrWhiteSpace($offlineKey)) {
        Write-Host "      Lab password did not match; trying saved Offline Recovery Key..." -ForegroundColor Yellow
        "$offlineKey`n" | & $coreExe --prepare-uninstall | Out-Null
        $authEc = $LASTEXITCODE
    }
    if ($authEc -ne 0) {
        Write-Error "[ABORT] Uninstall authorization failed (--prepare-uninstall exit=$authEc). Refusing to stop/delete Magen services."
        exit $authEc
    }
    Write-Host "      --prepare-uninstall authorized (exit=0)." -ForegroundColor Green
}

# 2. Disable, stop, and delete services
Write-Host "[2/6] Stopping and deleting MagenWatchdog & MagenCore services..." -ForegroundColor Cyan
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

# 3. Reset System Proxy across all users + WinINet refresh (HIGH-81)
Write-Host "[3/6] Resetting WinINET System Proxy across all user profiles..." -ForegroundColor Cyan
Reset-SystemProxyAllUsers

# 4. Remove Root CA
if (Test-Path -LiteralPath $coreExe) {
    Write-Host "[4/6] Removing Magen Local Filtering CA..." -ForegroundColor Cyan
    & $coreExe --uninstall-ca | Out-Null
}

# 5. Run Inno Setup uninstaller silently if present, then clean locked directories
Write-Host "[5/6] Removing installed binaries and locked ProgramData directories..." -ForegroundColor Cyan
$innoUnins = Join-Path $InstallDir 'unins000.exe'
if (Test-Path -LiteralPath $innoUnins) {
    $uProc = Start-Process -FilePath $innoUnins -ArgumentList '/VERYSILENT /NORESTART /SUPPRESSMSGBOXES' -Wait -PassThru
    Write-Host "      Inno unins000.exe exited with code $($uProc.ExitCode)." -ForegroundColor Green
}
if (Test-Path -LiteralPath $InstallDir) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
}
if (-not $KeepDataDir -and (Test-Path -LiteralPath 'C:\ProgramData\Magen')) {
    # Take ownership & grant Administrators full control so SYSTEM-locked secrets/ & config/ are removed cleanly
    & takeown.exe /F 'C:\ProgramData\Magen' /R /A /D Y 2>&1 | Out-Null
    & icacls.exe 'C:\ProgramData\Magen' /grant "*S-1-5-32-544:(OI)(CI)F" /T /C /Q 2>&1 | Out-Null
    Remove-Item -LiteralPath 'C:\ProgramData\Magen' -Recurse -Force -ErrorAction SilentlyContinue
}

# 6. Clear registry key and QA lab secret session files (HIGH-79)
Write-Host "[6/6] Cleaning registry entries and QA lab session files..." -ForegroundColor Cyan
Remove-Item -Path 'HKLM:\SOFTWARE\Magen' -Recurse -Force -ErrorAction SilentlyContinue
foreach ($dirToClean in @($labDataDir, $legacyLabDir)) {
    if (Test-Path -LiteralPath $dirToClean) {
        Remove-Item -LiteralPath $dirToClean -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "`n[OK] Magen QA Lab uninstalled cleanly! System Proxy restored and secrets scrubbed." -ForegroundColor Green
exit 0
