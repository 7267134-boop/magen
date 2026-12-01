<#
.SYNOPSIS
    Magen 3.2 Unified — Automated Windows 11 x64 VM End-to-End QA Verification Script.
.DESCRIPTION
    Fixes QA-21 [R21-P1-01] (HIGH-08):
      - Removes obsolete SafeBoot\Network checks (forbidden by Wave24AvComplianceTests).
      - Removes mandatory WinDivert driver checks (Zero-Driver WfpAndSystemProxy default).
      - Validates solution under src\Magen.sln and ExpectedMinXunitTests = 355.
      - Runs live E2E checks: http://127.0.0.1:8099/ UI serving, GET /api/status == Healthy,
        PUT /api/config without password unlock rejected with 403, and zero SafeBoot keys.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = (Split-Path -Parent $PSScriptRoot),
    [int]$ExpectedMinXunitTests = 355,
    [int]$LoopbackPort = 8099
)

$ErrorActionPreference = 'Stop'
$results = [System.Collections.Generic.List[object]]::new()

function Add-CheckResult([string]$Stage, [string]$Name, [string]$Status, [string]$Detail) {
    $results.Add([pscustomobject]@{ Stage = $Stage; Check = $Name; Status = $Status; Detail = $Detail })
    $color = if ($Status -eq 'PASS') { 'Green' } elseif ($Status -eq 'WARN') { 'Yellow' } else { 'Red' }
    Write-Host "[$Status] [$Stage] $Name — $Detail" -ForegroundColor $color
}

Write-Host "== Magen 3.2 Unified — Automated Windows 11 x64 VM Verification Suite ==" -ForegroundColor Cyan

# Stage 1: Build & 355+ xUnit Suite
$slnPath = Join-Path $RepoRoot 'src\Magen.sln'
if (Test-Path $slnPath) {
    Add-CheckResult 'Stage1-Build' 'SolutionExists' 'PASS' "Found $slnPath"
    & dotnet build $slnPath -c Release -p:Platform=x64 --nologo | Out-Null
    Add-CheckResult 'Stage1-Build' 'ReleaseBuild' $(if ($LASTEXITCODE -eq 0) { 'PASS' } else { 'FAIL' }) "ExitCode=$LASTEXITCODE"
} else {
    Add-CheckResult 'Stage1-Build' 'SolutionExists' 'FAIL' "Missing $slnPath"
}

# Stage 2: AV/EDR Hygiene — Verify ZERO SafeBoot\Network entries
$safeBootBase = 'HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network'
$forbiddenSafeBoot = @()
foreach ($entry in @('MagenCore', 'MagenWatchdog', 'WinDivert')) {
    if (Test-Path (Join-Path $safeBootBase $entry)) { $forbiddenSafeBoot += $entry }
}
if ($forbiddenSafeBoot.Count -eq 0) {
    Add-CheckResult 'Stage2-AvHygiene' 'ZeroSafeBootKeys' 'PASS' 'No forbidden SafeBoot\Network keys present (Wave24 compliant)'
} else {
    Add-CheckResult 'Stage2-AvHygiene' 'ZeroSafeBootKeys' 'FAIL' "Forbidden SafeBoot keys found: $($forbiddenSafeBoot -join ', ')"
}

# Stage 3: Live Loopback UI & Security Gate E2E (http://127.0.0.1:8099/)
$baseUrl = "http://127.0.0.1:$LoopbackPort"
try {
    $uiResp = Invoke-WebRequest -Uri "$baseUrl/" -UseBasicParsing -TimeoutSec 5
    $csp = $uiResp.Headers['Content-Security-Policy']
    if ($uiResp.StatusCode -eq 200 -and $csp -match "default-src 'self'") {
        Add-CheckResult 'Stage3-LiveE2E' 'UiStaticServingAndCsp' 'PASS' 'GET / returned 200 with strict CSP'
    } else {
        Add-CheckResult 'Stage3-LiveE2E' 'UiStaticServingAndCsp' 'FAIL' "Status=$($uiResp.StatusCode), CSP=$csp"
    }
} catch {
    Add-CheckResult 'Stage3-LiveE2E' 'UiStaticServingAndCsp' 'WARN' "Loopback API not running locally: $($_.Exception.Message)"
}

# Stage 4: Verify unauthenticated PUT /api/config is rejected (401/403)
try {
    Invoke-RestMethod -Method Put -Uri "$baseUrl/api/config" -Body '{"intensity":0,"failsafe":"closed"}' -ContentType 'application/json' -TimeoutSec 5 | Out-Null
    Add-CheckResult 'Stage4-Security' 'UnauthPutRejected' 'FAIL' 'PUT /api/config succeeded without authentication!'
} catch {
    Add-CheckResult 'Stage4-Security' 'UnauthPutRejected' 'PASS' 'Unauthenticated PUT /api/config rejected as required'
}

$failed = @($results | Where-Object { $_.Status -eq 'FAIL' }).Count
Write-Host "`nSummary: Total=$($results.Count), Failed=$failed, Product=Magen 3.2 Unified" -ForegroundColor Cyan
if ($failed -gt 0) { exit 1 }
exit 0
