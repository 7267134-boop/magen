# Runs the Magen 3.7.3 unit-test suite with a TRX logger for reliable results.
# Usage: run_tests.ps1 [-Filter <xunit-filter>] [-Root <repo-root>]
[CmdletBinding()]
param(
    [string]$Filter = "",
    [string]$Root = (Split-Path -Parent $PSScriptRoot)
)

$ErrorActionPreference = "Continue"
Set-StrictMode -Version Latest

$dir = (Resolve-Path -LiteralPath $Root).Path
$proj = Join-Path $dir "tests\Magen.Tests\Magen.Tests.csproj"
if (-not (Test-Path -LiteralPath $proj)) {
    throw "Test project not found at: $proj"
}

$log = Join-Path $env:TEMP ("magen-trx-run-" + [Guid]::NewGuid().ToString("N").Substring(0, 8) + ".log")

# Safely stop only stale testhost processes scoped to this Magen repository root.
try {
    $staleHosts = Get-CimInstance Win32_Process -Filter "Name LIKE 'testhost%'" -ErrorAction SilentlyContinue |
        Where-Object {
            ($_.CommandLine -and $_.CommandLine.IndexOf($dir, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) -or
            ($_.ExecutablePath -and $_.ExecutablePath.IndexOf($dir, [System.StringComparison]::OrdinalIgnoreCase) -ge 0)
        }
    foreach ($proc in $staleHosts) {
        Write-Host "[CLEANUP] Stopping stale Magen testhost PID $($proc.ProcessId)..." -ForegroundColor Yellow
        Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
    }
}
catch {
    Write-Host "[WARN] Could not inspect stale testhost processes: $($_.Exception.Message)" -ForegroundColor Yellow
}

$resultsDir = Join-Path $dir "TestResults"
$dotnetArgs = @(
    "test", $proj,
    "-c", "Release",
    "-p:Platform=x64",
    "--nologo",
    "-v", "q",
    "--results-directory", $resultsDir,
    "--logger", "trx;LogFileName=review.trx"
)
if (-not [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform([System.Runtime.InteropServices.OSPlatform]::Windows)) {
    $dotnetArgs += "-p:EnableWindowsTargeting=true"
}
if ($Filter -ne "") {
    $dotnetArgs += @("--filter", $Filter)
}

& dotnet @dotnetArgs > $log 2>&1
$exitCode = $LASTEXITCODE
Write-Host ("exit-code: " + $exitCode)

$trx = $null
if (Test-Path -LiteralPath $resultsDir) {
    $trx = Get-ChildItem -LiteralPath $resultsDir -Filter "review.trx" -Recurse -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
}

if ($trx) {
    [xml]$x = [IO.File]::ReadAllText($trx.FullName, [System.Text.Encoding]::UTF8)
    $ns = New-Object System.Xml.XmlNamespaceManager($x.NameTable)
    $ns.AddNamespace("m", "http://microsoft.com/schemas/VisualStudio/TeamTest/2010")
    $c = $x.SelectSingleNode("//m:Counters", $ns)
    if ($c) {
        Write-Host ("COUNTERS: " + $c.OuterXml)
    }
    $failed = $x.SelectNodes('//m:UnitTestResult[@outcome="Failed"]', $ns)
    foreach ($f in $failed) {
        Write-Host ("FAILED-TEST: " + $f.testName)
        $mn = $f.SelectSingleNode(".//m:Message", $ns)
        if ($mn) {
            $t = $mn.InnerText -replace "\s+", " "
            Write-Host ("MSG: " + $t.Substring(0, [Math]::Min(700, $t.Length)))
        }
    }
}
else {
    Write-Host "no trx found"
    if (Test-Path -LiteralPath $log) {
        Get-Content -LiteralPath $log -Tail 12
    }
}

exit $exitCode
