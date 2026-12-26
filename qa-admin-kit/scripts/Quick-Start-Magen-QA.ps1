<#
.SYNOPSIS
    Magen 3.7.3 VM QA Lab - 1-Click Instant Deploy, Auto-Seed (STDIN) & Launch Admin QA Studio.
.DESCRIPTION
    QA-LAB ONLY (strictly separate from Production Installer).
    Wave 09 (HIGH-79 / SCR-20261222-09):
    - Generates a cryptographically random lab password (zero hardcoded default passwords).
    - Encrypts lab session secrets with Windows DPAPI (CurrentUser) under $env:LOCALAPPDATA\Magen-QA-Lab
      with Administrators/SYSTEM-only ACLs (zero plaintext secrets in world-readable ProgramData).
    - Fails closed if --install-ca or --grant-sandbox-acls returns a non-zero exit code.
#>
[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\Program Files\Magen',
    [string]$LabPassword = '',
    # What/How/Why (SCR-20261226-23, INFO-14): Keep canonical lab defaults aligned with AdminQaEngine.cs.
    [string]$LabEmail = 'qa-lab@magen.local',
    [int]$InitialIntensity = 50,
    [switch]$SkipStudioLaunch
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue

$kitRoot = Split-Path -Parent $PSScriptRoot
$labDataDir = Join-Path $env:LOCALAPPDATA 'Magen-QA-Lab'
$labConfigPath = Join-Path $labDataDir 'lab-session.dpapi.json'
$dpapiEntropy = [System.Text.Encoding]::UTF8.GetBytes('Magen-QA-Lab-Session-v3.7.3')

function Protect-LabSecret([string]$PlainText) {
    if ([string]::IsNullOrEmpty($PlainText)) { return '' }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($PlainText)
    $enc = [System.Security.Cryptography.ProtectedData]::Protect(
        $bytes, $dpapiEntropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    return [Convert]::ToBase64String($enc)
}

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

function New-RandomLabPassword {
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*'
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $buf = New-Object byte[] 20
        $rng.GetBytes($buf)
        $chars = for ($i = 0; $i -lt 20; $i++) { $alphabet[$buf[$i] % $alphabet.Length] }
        return ('Mg!' + (-join $chars))
    } finally {
        $rng.Dispose()
    }
}

function Lock-LabDirectoryAcl([string]$Path) {
    New-Item -ItemType Directory -Force -Path $Path | Out-Null
    try {
        & icacls.exe $Path /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "$($env:USERNAME):(OI)(CI)F" 2>&1 | Out-Null
    } catch {}
}

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  Magen 3.7.3 - VM QA Lab Instant Setup & Admin Studio Launcher  " -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan

# Restrict lab session directory ACL and remove any legacy plaintext ProgramData file
Lock-LabDirectoryAcl $labDataDir
$legacyPlainPath = 'C:\ProgramData\Magen-QA-Lab\lab-session.json'
if (Test-Path -LiteralPath $legacyPlainPath) {
    Remove-Item -LiteralPath $legacyPlainPath -Force -ErrorAction SilentlyContinue
}

$existingSession = $null
if (Test-Path -LiteralPath $labConfigPath) {
    try { $existingSession = Get-Content -LiteralPath $labConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json } catch {}
}

if ([string]::IsNullOrWhiteSpace($LabPassword)) {
    if ($existingSession -and -not [string]::IsNullOrWhiteSpace($existingSession.labPasswordProtected)) {
        $LabPassword = Unprotect-LabSecret ([string]$existingSession.labPasswordProtected)
    }
    if ([string]::IsNullOrWhiteSpace($LabPassword)) {
        $LabPassword = New-RandomLabPassword
    }
}

# 1. Install bundled offline VC++ 2015-2022 x64 Runtime if needed
$sys32 = [Environment]::GetFolderPath('System')
$needVc = (-not (Test-Path (Join-Path $sys32 'vcruntime140.dll'))) -or
          (-not (Test-Path (Join-Path $sys32 'vcruntime140_1.dll'))) -or
          (-not (Test-Path (Join-Path $sys32 'msvcp140.dll')))
$vcExe = Join-Path $kitRoot 'prereqs\vc_redist.x64.exe'
if ($needVc -and (Test-Path -LiteralPath $vcExe)) {
    Write-Host "[1/6] Installing bundled offline Visual C++ x64 Runtime..." -ForegroundColor Yellow
    $p = Start-Process -FilePath $vcExe -ArgumentList '/install /quiet /norestart' -Wait -PassThru
    if ($p.ExitCode -notin @(0, 1638, 3010)) {
        throw "vc_redist.x64.exe failed with exit code $($p.ExitCode)."
    }
    Write-Host "      vc_redist.x64.exe exited with code $($p.ExitCode)." -ForegroundColor Green
} elseif ($needVc) {
    # What/How/Why (SCR-20261226-23, LOW-54): Do not print false "already present" when VC++ DLLs and installer are both missing.
    Write-Warning "[1/6] Visual C++ x64 Runtime DLLs are missing and bundled vc_redist.x64.exe was not found at '$vcExe'."
} else {
    Write-Host "[1/6] Visual C++ x64 Runtime already present." -ForegroundColor Green
}

# 2. Deploy runtime files from bundled magen-runtime\ if available
$bundledRuntime = Join-Path $kitRoot 'magen-runtime'
$coreExe = Join-Path $InstallDir 'Magen.Core.exe'
$watchdogExe = Join-Path $InstallDir 'Magen.Watchdog.exe'

if (Test-Path -LiteralPath (Join-Path $bundledRuntime 'Magen.Core.exe')) {
    Write-Host "[2/6] Stopping existing Magen services (if any) and deploying bundled runtime..." -ForegroundColor Yellow
    foreach ($svcName in @('MagenWatchdog', 'MagenCore')) {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Stopped') {
            Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue
            for ($w = 0; $w -lt 30; $w++) {
                $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
                if (-not $svc -or $svc.Status -eq 'Stopped') { break }
                Start-Sleep -Milliseconds 500
            }
        }
    }
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item -Path (Join-Path $bundledRuntime '*') -Destination $InstallDir -Recurse -Force
    Write-Host "      Deployed Magen 3.7.3 runtime to $InstallDir." -ForegroundColor Green
} elseif (Test-Path -LiteralPath $coreExe) {
    Write-Host "[2/6] Using existing Magen installation at $InstallDir." -ForegroundColor Green
} else {
    throw "Magen.Core.exe not found in '$InstallDir' or '$bundledRuntime'. Extract Magen-3.7.3-Admin-QA-Lab-Full-Offline.zip OR install MagenSetup-3.7.3-x64.exe first."
}

# Ensure ProgramData directories exist
foreach ($sub in @('config', 'bundles', 'certs', 'logs', 'state', 'verdict-store')) {
    New-Item -ItemType Directory -Force -Path (Join-Path 'C:\ProgramData\Magen' $sub) | Out-Null
}

# 3. Root CA + AppContainer Sandbox ACLs (HIGH-79 / SCR-20261222-09: fail-closed exit code checks)
Write-Host "[3/6] Provisioning Root CA and AppContainer Sandbox ACLs..." -ForegroundColor Yellow
$ErrorActionPreference = 'Continue'
$caOut = @(& $coreExe --install-ca 2>&1)
$caEc = $LASTEXITCODE
if ($caEc -ne 0) {
    $ErrorActionPreference = 'Stop'
    throw "--install-ca failed (exit=$caEc): $($caOut -join ' | ')"
}
$aclOut = @(& $coreExe --grant-sandbox-acls 2>&1)
$aclEc = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
if ($aclEc -ne 0) {
    throw "--grant-sandbox-acls failed (exit=$aclEc): $($aclOut -join ' | ')"
}

# 4. Seed lab credentials via STDIN pipe if not already seeded
$secretsHash = 'C:\ProgramData\Magen\secrets\uninstall.hash.bin'
$offlineKey = if ($existingSession -and $existingSession.offlineRecoveryKeyProtected) {
    Unprotect-LabSecret ([string]$existingSession.offlineRecoveryKeyProtected)
} else { '' }

# What/How/Why (SCR-20261226-19, MED-102): Test-Path returns $false on SYSTEM-ACL'd secrets\,
# so treat "already configured" from --seed-install-credentials as non-fatal idempotent success.
if (-not (Test-Path -LiteralPath $secretsHash)) {
    Write-Host "[4/6] Seeding VM Lab credentials via STDIN pipe (zero CLI passwords)..." -ForegroundColor Yellow
    $ErrorActionPreference = 'Continue'
    $seedOut = @("$LabPassword`n$LabEmail`n$InitialIntensity`n" | & $coreExe --seed-install-credentials 2>&1)
    $seedEc = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    $seedJoined = ($seedOut -join ' | ')
    if ($seedEc -ne 0 -and $seedJoined -notmatch '(?i)already configured') {
        throw "Credential seeding failed (exit=$seedEc): $seedJoined"
    }
    if ($seedEc -ne 0) {
        Write-Host "      Existing credentials detected ('already configured' — continuing cleanly)." -ForegroundColor Green
    } else {
        $keyLine = $seedOut | Where-Object { $_ -match '^OFFLINE_RECOVERY_KEY=' } | Select-Object -First 1
        if ($keyLine) {
            $offlineKey = ($keyLine -replace '^OFFLINE_RECOVERY_KEY=', '').Trim()
        }
        Write-Host "      Credentials seeded (Intensity=$InitialIntensity). Secrets DPAPI-encrypted in $labConfigPath." -ForegroundColor Green
    }
} else {
    Write-Host "[4/6] Existing Magen credentials detected (skipping re-seed)." -ForegroundColor Green
}

# Persist DPAPI-encrypted lab session metadata (ZERO plaintext passwords or recovery keys on disk!)
$sessionObj = [ordered]@{
    installDir                  = $InstallDir
    labPasswordProtected        = Protect-LabSecret $LabPassword
    labEmail                    = $LabEmail
    offlineRecoveryKeyProtected = Protect-LabSecret $offlineKey
    magenApiUrl                 = 'http://127.0.0.1:8099'
    qaStudioUrl                 = 'http://127.0.0.1:8199'
    updatedUtc                  = (Get-Date).ToUniversalTime().ToString('o')
}
$sessionObj | ConvertTo-Json -Depth 4 | ForEach-Object { [System.IO.File]::WriteAllText($labConfigPath, $_, [System.Text.UTF8Encoding]::new($false)) }

# 5. Register & start Windows Services
Write-Host "[5/6] Registering and starting MagenCore & MagenWatchdog services..." -ForegroundColor Yellow
$ErrorActionPreference = 'Continue'
& sc.exe create MagenCore binPath= "`"$coreExe`"" start= auto obj= LocalSystem DisplayName= "Magen 3.7.3 - Core (QA Lab)" | Out-Null
& sc.exe config MagenCore binPath= "`"$coreExe`"" start= auto obj= LocalSystem | Out-Null
& sc.exe failure MagenCore reset= 86400 actions= restart/5000/restart/5000/restart/10000 | Out-Null

& sc.exe create MagenWatchdog binPath= "`"$watchdogExe`"" start= auto obj= LocalSystem DisplayName= "Magen 3.7.3 - Watchdog (QA Lab)" | Out-Null
& sc.exe config MagenWatchdog binPath= "`"$watchdogExe`"" start= auto obj= LocalSystem | Out-Null
& sc.exe failure MagenWatchdog reset= 86400 actions= restart/5000/restart/5000/restart/10000 | Out-Null

& sc.exe start MagenCore | Out-Null
Start-Sleep -Seconds 2
& sc.exe start MagenWatchdog | Out-Null
$ErrorActionPreference = 'Stop'

# Wait briefly for LoopbackConfigApi (:8099) — bypass WinINET system proxy on loopback (MED-116).
$ready = $false
for ($i = 0; $i -lt 15; $i++) {
    try {
        $req = [System.Net.WebRequest]::Create('http://127.0.0.1:8099/')
        $req.Proxy = $null
        $req.Timeout = 2000
        $resp = $req.GetResponse()
        try {
            if ([int]$resp.StatusCode -eq 200) { $ready = $true; break }
        } finally {
            $resp.Dispose()
        }
    } catch {}
    Start-Sleep -Milliseconds 600
}
if ($ready) {
    Write-Host "[OK] MagenCore Loopback API is LIVE at http://127.0.0.1:8099/" -ForegroundColor Green
} else {
    Write-Host "[WARN] MagenCore is still starting; Admin QA Studio will auto-reconnect." -ForegroundColor Yellow
}

# 6. Launch Admin QA Studio
if (-not $SkipStudioLaunch) {
    Write-Host "[6/6] Launching Magen Admin QA Studio at http://127.0.0.1:8199/ ..." -ForegroundColor Cyan
    & (Join-Path $PSScriptRoot 'Start-Admin-QA-Server.ps1') -InstallDir $InstallDir
}
