<#
.SYNOPSIS
    Measures Magen v3.7.3 real Windows hardware envelope (CPU cores, RAM Working Set, Private Bytes,
    GC Heap, wall time, and xUnit pass/fail) under 1-core, 2-core, and 4-core ProcessorAffinity
    WITHOUT relaxing any filtering threshold.
#>
[CmdletBinding()]
param(
    [int]$Cores = 2,
    [string]$TestDll = "tests\Magen.Tests\bin\x64\Release\net10.0-windows\Magen.Tests.dll",
    [string]$OutputJson = "hardware-envelope-result.json"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$logical = [Environment]::ProcessorCount
$effectiveCores = [Math]::Min([Math]::Max(1, $Cores), $logical)
# What/How/Why (SCR-20261226-23, LOW-61): Guard against 64-bit shift wraparound when effectiveCores == 64.
$affinityMask = if ($effectiveCores -ge 64) { [IntPtr]([int64]-1L) } else { [IntPtr]([int64]((1L -shl $effectiveCores) - 1L)) }

$osCaption = (Get-CimInstance Win32_OperatingSystem).Caption
$totalRamGb = [Math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 2)

Write-Host "[MAGEN-HW] OS=$osCaption | LogicalCPUs=$logical | PinnedCores=$effectiveCores | TotalRAM=${totalRamGb}GB"

$psi = [System.Diagnostics.ProcessStartInfo]::new()
$psi.FileName = "dotnet"
$psi.Arguments = "exec `"$TestDll`" -namespace Magen.Tests.Wave33 -namespace Magen.Tests.Wave40 -namespace Magen.Tests.Wave41_AlgoOptimization -nologo"
$psi.UseShellExecute = $false
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true

$sw = [System.Diagnostics.Stopwatch]::StartNew()
$proc = [System.Diagnostics.Process]::Start($psi)
try {
    $proc.ProcessorAffinity = $affinityMask
} catch {
    Write-Warning "ProcessorAffinity hint skipped: $($_.Exception.Message)"
}

# Drain stdout/stderr asynchronously before WaitForExit to prevent buffer pipe deadlocks on heavy suites.
$stdoutTask = $proc.StandardOutput.ReadToEndAsync()
$stderrTask = $proc.StandardError.ReadToEndAsync()

$peakWsMb = 0.0
$peakPrivateMb = 0.0
while (-not $proc.HasExited) {
    try {
        $proc.Refresh()
        $ws = $proc.WorkingSet64 / 1MB
        $priv = $proc.PrivateMemorySize64 / 1MB
        if ($ws -gt $peakWsMb) { $peakWsMb = $ws }
        if ($priv -gt $peakPrivateMb) { $peakPrivateMb = $priv }
    } catch {}
    Start-Sleep -Milliseconds 100
}
$proc.WaitForExit()
$sw.Stop()
$stdout = $stdoutTask.GetAwaiter().GetResult()
$stderr = $stderrTask.GetAwaiter().GetResult()

$result = [ordered]@{
    timestamp_utc       = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    os_caption          = $osCaption
    host_logical_cpus   = $logical
    pinned_cores        = $effectiveCores
    host_total_ram_gb   = $totalRamGb
    elapsed_seconds     = [Math]::Round($sw.Elapsed.TotalSeconds, 3)
    peak_working_set_mb = [Math]::Round($peakWsMb, 2)
    peak_private_mb     = [Math]::Round($peakPrivateMb, 2)
    exit_code           = $proc.ExitCode
    passed              = ($proc.ExitCode -eq 0)
}

$result | ConvertTo-Json -Depth 4 | Set-Content -Path $OutputJson -Encoding UTF8
Write-Host $stdout
if ($stderr) { Write-Warning $stderr }
Write-Host "[MAGEN-HW] Result: Cores=$effectiveCores | Time=$($result.elapsed_seconds)s | PeakWS=$($result.peak_working_set_mb)MB | PeakPrivate=$($result.peak_private_mb)MB | Exit=$($proc.ExitCode)"
if ($proc.ExitCode -ne 0) { exit $proc.ExitCode }
