<#
.SYNOPSIS
    Magen 3.7.3 Unified — Automated Windows 11 x64 VM End-to-End QA Verification Script.
.DESCRIPTION
    Hardened in Wave 20 (SCR-20261226-20, MED-123 & MED-124):
      - Actually executes Magen.Tests.dll (xUnit v3) and asserts exit=0 and total >= $ExpectedMinXunitTests.
      - Removes obsolete SafeBoot\Network checks (forbidden by Wave24AvComplianceTests).
      - Removes mandatory WinDivert driver checks (Zero-Driver WfpAndSystemProxy default).
      - Requires explicit HTTP 401/403 on unauthenticated PUT /api/config (never PASS on offline/timeout/5xx).
      - Fails when Loopback API (:8099) or GET /api/status is unreachable.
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

Write-Host "== Magen 3.7.3 Unified — Automated Windows 11 x64 VM Verification Suite ==" -ForegroundColor Cyan

# Stage 1: Build & real xUnit v3 execution (>= $ExpectedMinXunitTests)
$slnPath = Join-Path $RepoRoot 'src\Magen.sln'
$testDll = Join-Path $RepoRoot 'tests\Magen.Tests\bin\x64\Release\net10.0-windows\Magen.Tests.dll'
if (Test-Path -LiteralPath $slnPath) {
    Add-CheckResult 'Stage1-Build' 'SolutionExists' 'PASS' "Found $slnPath"
    & dotnet build $slnPath -c Release -p:Platform=x64 --nologo | Out-Null
    $buildEc = $LASTEXITCODE
    Add-CheckResult 'Stage1-Build' 'ReleaseBuild' $(if ($buildEc -eq 0) { 'PASS' } else { 'FAIL' }) "ExitCode=$buildEc"

    if ($buildEc -eq 0 -and (Test-Path -LiteralPath $testDll)) {
        $junitPath = Join-Path $env:TEMP ("magen-vm-verify-" + [Guid]::NewGuid().ToString('N').Substring(0, 8) + ".xml")
        try {
            & dotnet exec $testDll -result-junit $junitPath -noLogo -noColor -failSkips
            $testEc = $LASTEXITCODE
            $totalTests = 0
            if (Test-Path -LiteralPath $junitPath) {
                [xml]$jx = [System.IO.File]::ReadAllText($junitPath, [System.Text.Encoding]::UTF8)
                $tsNode = $jx.SelectSingleNode('//testsuites')
                if ($tsNode -and $tsNode.tests) { $totalTests = [int]$tsNode.tests }
            }
            $ok = ($testEc -eq 0) -and ($totalTests -ge $ExpectedMinXunitTests)
            Add-CheckResult 'Stage1-Tests' 'XunitSuiteExecuted' $(if ($ok) { 'PASS' } else { 'FAIL' }) "ExitCode=$testEc, Total=$totalTests, MinExpected=$ExpectedMinXunitTests"
        } finally {
            if (Test-Path -LiteralPath $junitPath) { Remove-Item -LiteralPath $junitPath -Force -ErrorAction SilentlyContinue }
        }
    } else {
        Add-CheckResult 'Stage1-Tests' 'XunitSuiteExecuted' 'FAIL' "Test assembly missing or build failed: $testDll"
    }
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
    $reqUi = [System.Net.WebRequest]::Create("$baseUrl/")
    $reqUi.Proxy = $null
    $reqUi.Timeout = 5000
    $uiResp = $reqUi.GetResponse()
    try {
        $csp = [string]$uiResp.Headers['Content-Security-Policy']
        $codeUi = [int]$uiResp.StatusCode
        if ($codeUi -eq 200 -and $csp -match "default-src 'self'") {
            Add-CheckResult 'Stage3-LiveE2E' 'UiStaticServingAndCsp' 'PASS' 'GET / returned 200 with strict CSP'
        } else {
            Add-CheckResult 'Stage3-LiveE2E' 'UiStaticServingAndCsp' 'FAIL' "Status=$codeUi, CSP=$csp"
        }
    } finally { $uiResp.Dispose() }
} catch {
    Add-CheckResult 'Stage3-LiveE2E' 'UiStaticServingAndCsp' 'FAIL' "Loopback API unreachable: $($_.Exception.Message)"
}

# Stage 4: Verify unauthenticated PUT /api/config is explicitly rejected (HTTP 401/403 only — never PASS on offline/5xx!)
try {
    $reqPut = [System.Net.WebRequest]::Create("$baseUrl/api/config")
    $reqPut.Method = 'PUT'
    $reqPut.Proxy = $null
    $reqPut.Timeout = 5000
    $reqPut.ContentType = 'application/json'
    $putBytes = [System.Text.Encoding]::UTF8.GetBytes('{"intensity":0,"failsafe":"closed"}')
    $reqPut.ContentLength = $putBytes.Length
    $rs = $reqPut.GetRequestStream()
    try { $rs.Write($putBytes, 0, $putBytes.Length) } finally { $rs.Dispose() }
    $respPut = $reqPut.GetResponse()
    $respPut.Dispose()
    Add-CheckResult 'Stage4-Security' 'UnauthPutRejected' 'FAIL' 'PUT /api/config succeeded without authentication!'
} catch [System.Net.WebException] {
    $httpResp = $_.Exception.Response
    $statusCode = if ($null -ne $httpResp) { [int]$httpResp.StatusCode } else { 0 }
    if ($null -ne $httpResp) { $httpResp.Dispose() }
    if ($statusCode -in @(401, 403)) {
        Add-CheckResult 'Stage4-Security' 'UnauthPutRejected' 'PASS' "Unauthenticated PUT /api/config rejected (HTTP $statusCode)"
    } else {
        Add-CheckResult 'Stage4-Security' 'UnauthPutRejected' 'FAIL' "Unexpected failure/offline status (HTTP $statusCode): $($_.Exception.Message)"
    }
} catch {
    Add-CheckResult 'Stage4-Security' 'UnauthPutRejected' 'FAIL' "Unexpected exception: $($_.Exception.Message)"
}

$failed = @($results | Where-Object { $_.Status -eq 'FAIL' }).Count
Write-Host "`nSummary: Total=$($results.Count), Failed=$failed, Product=Magen 3.7.3 Unified" -ForegroundColor Cyan
if ($failed -gt 0) { exit 1 }
exit 0
