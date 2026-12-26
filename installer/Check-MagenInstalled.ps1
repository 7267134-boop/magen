<#
.SYNOPSIS
    Magen 3.7.3 — Post-Install Health Verification Script for Installed Windows VMs (No SDK/Source Required).
.DESCRIPTION
    Verifies a live installation of MagenSetup-3.7.3-x64.exe inside a Windows 10/11 VM or Windows Sandbox:
    - MagenCore & MagenWatchdog Windows Services running
    - Signed AI models, DNS seed, MDIC dictionary, calibration & trust-policy present
    - Visual C++ 2015-2022 x64 runtime DLLs present (required by onnxruntime.dll / libSkiaSharp.dll)
    - Magen Local Filtering CA present in Cert:\LocalMachine\Root
    - Loopback dashboard http://127.0.0.1:8099/ reachable & unauthenticated PUT /api/config rejected
    - Zero forbidden SafeBoot\Network keys
#>
[CmdletBinding()]
param(
    [string]$InstallDir = 'C:\Program Files\Magen',
    [int]$LoopbackPort = 8099
)

$ErrorActionPreference = 'Continue'
$results = [System.Collections.Generic.List[object]]::new()

function Add-Check([string]$Category, [string]$Name, [string]$Status, [string]$Detail) {
    $results.Add([pscustomobject]@{ Category = $Category; Check = $Name; Status = $Status; Detail = $Detail })
    $color = switch ($Status) { 'PASS' { 'Green' } 'WARN' { 'Yellow' } default { 'Red' } }
    Write-Host "[$Status] [$Category] $Name - $Detail" -ForegroundColor $color
}

Write-Host "== Magen 3.7.3 — Installed VM Health Check ==" -ForegroundColor Cyan

# 1. Core install files
$coreFiles = @(
    'Magen.Core.exe',
    'Magen.Watchdog.exe',
    'Magen.AI.Worker.exe',
    'Magen.App.exe',
    'appsettings.json',
    'ui\index.html',
    'artifacts\trust-policy.json',
    'artifacts\sni-bypass-il.json',
    'artifacts\modesty-calibration-0-100.json',
    'artifacts\modesty-calibration-0-100.json.sig',
    'artifacts\dns\magen-dns-v3.2-categorized.tsv.gz',
    'artifacts\dns\magen-dns-v3.2-categorized.tsv.gz.sig',
    'artifacts\dns\magen-dns-signing.pub',
    'models\dictionary_v2.mdic',
    'models\magen-dict-signing.pub',
    'models\vocab.txt',
    'models\vocab.txt.sig',
    'models\magen-model-signing.pub',
    'models\text_dictabert_int8.onnx',
    'models\text_dictabert_int8.onnx.sig',
    'models\magen-vision-v7.0-ultra-int8-fast.onnx',
    'models\magen-vision-v7.0-ultra-int8-fast.onnx.sig',
    'models\vision_mobilenetv3_v4_1_qa_int8.onnx',
    'models\vision_mobilenetv3_v4_1_qa_int8.onnx.sig'
)
$missingFiles = @()
foreach ($rel in $coreFiles) {
    if (-not (Test-Path -LiteralPath (Join-Path $InstallDir $rel))) { $missingFiles += $rel }
}
if ($missingFiles.Count -eq 0) {
    Add-Check 'Files' 'ProductionAssets' 'PASS' "All $($coreFiles.Count) core files present under $InstallDir"
} else {
    Add-Check 'Files' 'ProductionAssets' 'FAIL' "Missing files: $($missingFiles -join ', ')"
}

# 2. Visual C++ x64 runtime DLLs
$sys32 = [Environment]::GetFolderPath('System')
$vcDlls = @('vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll')
$missingVc = @($vcDlls | Where-Object { -not (Test-Path -LiteralPath (Join-Path $sys32 $_)) })
if ($missingVc.Count -eq 0) {
    Add-Check 'Runtime' 'VisualCppX64' 'PASS' 'vcruntime140.dll, vcruntime140_1.dll, msvcp140.dll present'
} else {
    Add-Check 'Runtime' 'VisualCppX64' 'FAIL' "Missing VC++ runtime DLLs: $($missingVc -join ', ')"
}

# 3. Windows Services
foreach ($svcName in @('MagenCore', 'MagenWatchdog')) {
    $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
    if ($null -eq $svc) {
        Add-Check 'Service' $svcName 'FAIL' 'Service not registered'
    } elseif ($svc.Status -eq 'Running') {
        Add-Check 'Service' $svcName 'PASS' "Running (StartType=$($svc.StartType))"
    } else {
        Add-Check 'Service' $svcName 'FAIL' "State=$($svc.Status) (expected Running)"
    }
}

# 4. Root CA certificate
$ca = Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | Where-Object { $_.Subject -like '*Magen Local Filtering CA*' }
if ($ca) {
    Add-Check 'TLS' 'RootCA' 'PASS' "Found in LocalMachine\Root (Thumbprint=$($ca[0].Thumbprint))"
} else {
    # What/How/Why (SCR-20261226-23, LOW-62): Missing Root CA MUST FAIL health check (non-zero exit), not WARN.
    Add-Check 'TLS' 'RootCA' 'FAIL' 'Magen Local Filtering CA not found in LocalMachine\Root'
}

# 5. Zero SafeBoot keys
$safeBootHits = @('MagenCore', 'MagenWatchdog', 'WinDivert' | Where-Object { Test-Path "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\$_" })
if ($safeBootHits.Count -eq 0) {
    Add-Check 'Hygiene' 'ZeroSafeBoot' 'PASS' 'No SafeBoot\Network keys present'
} else {
    Add-Check 'Hygiene' 'ZeroSafeBoot' 'FAIL' "Unexpected SafeBoot keys: $($safeBootHits -join ', ')"
}

# 6. Loopback Dashboard & API Auth Gate
$baseUrl = "http://127.0.0.1:$LoopbackPort"
try {
    $resp = Invoke-WebRequest -Uri "$baseUrl/" -UseBasicParsing -TimeoutSec 5
    if ($resp.StatusCode -eq 200) {
        Add-Check 'Dashboard' 'LoopbackUI' 'PASS' "GET $baseUrl/ -> HTTP 200"
    } else {
        Add-Check 'Dashboard' 'LoopbackUI' 'FAIL' "Unexpected HTTP $($resp.StatusCode)"
    }
} catch {
    Add-Check 'Dashboard' 'LoopbackUI' 'FAIL' "Dashboard unreachable: $($_.Exception.Message)"
}

# What/How/Why (SCR-20261226-20, MED-123): Require explicit HTTP 401/403 (never PASS on offline/timeout/5xx).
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
    Add-Check 'Security' 'UnauthPutBlocked' 'FAIL' 'Unauthenticated PUT /api/config succeeded!'
} catch [System.Net.WebException] {
    $httpResp = $_.Exception.Response
    $statusCode = if ($null -ne $httpResp) { [int]$httpResp.StatusCode } else { 0 }
    if ($null -ne $httpResp) { $httpResp.Dispose() }
    if ($statusCode -in @(401, 403)) {
        Add-Check 'Security' 'UnauthPutBlocked' 'PASS' "Unauthenticated PUT /api/config rejected (HTTP $statusCode)"
    } else {
        Add-Check 'Security' 'UnauthPutBlocked' 'FAIL' "Unexpected failure/offline status (HTTP $statusCode): $($_.Exception.Message)"
    }
} catch {
    Add-Check 'Security' 'UnauthPutBlocked' 'FAIL' "Unexpected error: $($_.Exception.Message)"
}

$failed = @($results | Where-Object { $_.Status -eq 'FAIL' }).Count
Write-Host "`nSummary: Total=$($results.Count), Failed=$failed" -ForegroundColor Cyan
if ($failed -gt 0) { exit 1 }
exit 0
