<#
.SYNOPSIS
    Magen AutoSync & GitHub Actions CI Watcher (Hardened, Dry-Run/Build-Only & PR-Safe)
    Applies newly synced .patch / .patch.raw files ONLY after mandatory SHA-256 verification,
    creates an isolated CI branch (never pushes directly to main), stages explicit paths from
    git apply --numstat (never git add -A), runs optional isolated Build-Only + PowerShell AST
    checks (NEVER executes Magen binaries, tests, or installers), opens a PR via gh CLI,
    and watches ALL GitHub Actions workflow runs for the pushed commit SHA.

.USAGE
    One-shot (apply verified patch to isolated branch, push, open PR, watch all workflows):
      .\Magen-AutoSync-And-WatchCI.ps1 -RepoPath "C:\path\to\magen" -PatchFolder "G:\My Drive\magen\03-Architecture-Docs-QA-And-Examples" -DryRunBuild

    Explicit patch with pinned SHA-256:
      .\Magen-AutoSync-And-WatchCI.ps1 -RepoPath "C:\path\to\magen" -PatchFile "C:\patches\Magen-fix.patch.raw" -ExpectedSha256 "<64-hex>" -DryRunBuild
#>

[CmdletBinding()]
param(
    [string]$RepoPath = (Get-Location).Path,
    [string]$PatchFolder = $PSScriptRoot,
    [string]$PatchFile = '',
    [string]$ExpectedSha256 = '',
    [string]$RepoSlug = '7267134-boop/magen',
    [string]$BaseBranch = 'main',
    [switch]$DryRunBuild,
    [switch]$Watch,
    [int]$PollSeconds = 30,
    [switch]$NoBrowser
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Write-Info([string]$Msg) { Write-Host "[MAGEN-SYNC] $Msg" -ForegroundColor Cyan }
function Write-Ok([string]$Msg)   { Write-Host "[MAGEN-OK]   $Msg" -ForegroundColor Green }
function Write-Warn([string]$Msg) { Write-Host "[MAGEN-WARN] $Msg" -ForegroundColor Yellow }
function Write-Err([string]$Msg)  { Write-Host "[MAGEN-ERR]  $Msg" -ForegroundColor Red }

function Assert-ExitCode([string]$Step) {
    if ($LASTEXITCODE -ne 0) {
        throw "$Step failed with exit code $LASTEXITCODE."
    }
}

function Get-FileSha256([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Load-StateMap([string]$StateFile) {
    $map = @{}
    if (Test-Path -LiteralPath $StateFile) {
        try {
            $raw = [System.IO.File]::ReadAllText($StateFile, [System.Text.Encoding]::UTF8)
            $obj = $raw | ConvertFrom-Json
            if ($obj -is [System.Array]) {
                foreach ($h in $obj) { $map[[string]$h] = 'applied' }
            } elseif ($null -ne $obj) {
                foreach ($prop in $obj.PSObject.Properties) {
                    $map[$prop.Name] = [string]$prop.Value
                }
            }
        } catch {
            Write-Warn "Could not parse state file '$StateFile'; starting fresh."
        }
    }
    return $map
}

function Save-StateEntry([string]$StateFile, [string]$Hash, [string]$Status) {
    $map = Load-StateMap $StateFile
    $map[$Hash] = $Status
    $json = ConvertTo-Json -InputObject $map -Depth 4
    [System.IO.File]::WriteAllText($StateFile, $json, [System.Text.UTF8Encoding]::new($false))
}

function Resolve-ExpectedSha256([string]$FullPatchPath) {
    if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
        $norm = $ExpectedSha256.Trim().ToLowerInvariant()
        if ($norm -notmatch '^[0-9a-f]{64}$') {
            throw "Invalid -ExpectedSha256 format: '$ExpectedSha256'"
        }
        return $norm
    }

    $candidates = @("$FullPatchPath.sha256")
    if ($FullPatchPath.EndsWith('.patch.raw', [System.StringComparison]::OrdinalIgnoreCase)) {
        $candidates += ($FullPatchPath.Substring(0, $FullPatchPath.Length - 4) + '.sha256')
    }
    foreach ($sidecar in $candidates) {
        if (Test-Path -LiteralPath $sidecar) {
            $content = ([System.IO.File]::ReadAllText($sidecar, [System.Text.Encoding]::UTF8)).Trim()
            $token = ($content -split '\s+')[0].ToLowerInvariant()
            if ($token -match '^[0-9a-f]{64}$') {
                return $token
            }
        }
    }
    return ''
}

function Test-PowerShellAst([string[]]$RelPaths) {
    $psFiles = @($RelPaths | Where-Object { $_ -like '*.ps1' })
    foreach ($rel in $psFiles) {
        $full = Join-Path $RepoPath $rel
        if (-not (Test-Path -LiteralPath $full)) { continue }
        $tokens = $null
        $errors = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($full, [ref]$tokens, [ref]$errors)
        if ($errors -and $errors.Count -gt 0) {
            $msg = ($errors | ForEach-Object { "L$($_.Extent.StartLineNumber): $($_.Message)" }) -join ' | '
            throw "PowerShell AST error in '$rel': $msg"
        }
        Write-Ok "AST OK: $rel"
    }
}

function Invoke-DryRunBuildOnly {
    Write-Info 'Running isolated Build-Only check (ZERO tests/binaries executed)...'
    $env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
    $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
    $env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'
    $env:MSBUILDDISABLENODEREUSE = '1'

    & dotnet restore '.\src\Magen.sln' --disable-build-servers
    Assert-ExitCode 'dotnet restore'

    & dotnet build '.\src\Magen.sln' -c Release -p:Platform=x64 -p:TreatWarningsAsErrors=true --no-restore --disable-build-servers '/nodeReuse:false'
    Assert-ExitCode 'dotnet build'

    Write-Ok 'Dry-Run Build-Only passed (0 warnings, 0 errors).'
}

function Invoke-GitHubApi([string]$Url) {
    $headers = @{
        'Accept'     = 'application/vnd.github+json'
        'User-Agent' = 'Magen-AutoSync-PS'
    }
    if ($env:GITHUB_TOKEN) {
        $headers['Authorization'] = "Bearer $($env:GITHUB_TOKEN)"
    }
    return Invoke-RestMethod -Uri $Url -Headers $headers -Method Get -TimeoutSec 30
}

function Wait-And-ReportAllCiRuns([string]$CommitSha, [string]$ReportOutDir, [string]$PatchName, [string]$CiBranch) {
    Write-Info "Waiting for GitHub Actions workflow runs for commit $($CommitSha.Substring(0,8)) on $CiBranch..."
    $runs = @()
    for ($i = 0; $i -lt 24; $i++) {
        Start-Sleep -Seconds 5
        try {
            $resp = Invoke-GitHubApi "https://api.github.com/repos/$RepoSlug/actions/runs?head_sha=$CommitSha&per_page=30"
            if ($resp.workflow_runs -and $resp.workflow_runs.Count -gt 0) {
                $runs = @($resp.workflow_runs)
                if ($i -ge 2) { break }
            }
        } catch {
            Write-Warn "GitHub API poll warning: $($_.Exception.Message)"
        }
    }

    if ($runs.Count -eq 0) {
        Write-Warn "No workflow runs detected within 2 minutes for $CommitSha."
        return 'no-runs'
    }

    Write-Ok "Detected $($runs.Count) workflow run(s) for $($CommitSha.Substring(0,8))."
    if (-not $NoBrowser -and $runs[0].html_url) {
        try { Start-Process $runs[0].html_url } catch {}
    }

    $deadline = (Get-Date).AddMinutes(45)
    while ((Get-Date) -lt $deadline) {
        $resp = Invoke-GitHubApi "https://api.github.com/repos/$RepoSlug/actions/runs?head_sha=$CommitSha&per_page=30"
        $runs = @($resp.workflow_runs)
        $pending = @($runs | Where-Object { $_.status -ne 'completed' })
        if ($pending.Count -eq 0) { break }
        Write-Info "$($pending.Count) / $($runs.Count) workflow run(s) still running... (waiting 20s)"
        Start-Sleep -Seconds 20
    }

    $allGreen = ($runs.Count -gt 0) -and ((@($runs | Where-Object { $_.status -ne 'completed' -or $_.conclusion -ne 'success' })).Count -eq 0)
    $overallConclusion = if ($allGreen) { 'success' } else { 'failure' }

    $lines = [System.Collections.ArrayList]@()
    [void]$lines.Add("# Magen CI Consolidated Run Report ($($CommitSha.Substring(0,8)))")
    [void]$lines.Add('')
    [void]$lines.Add("- **Timestamp (UTC):** $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))")
    [void]$lines.Add("- **Repository:** ``$RepoSlug``")
    [void]$lines.Add("- **Branch:** ``$CiBranch``")
    [void]$lines.Add("- **Patch Applied:** ``$PatchName``")
    [void]$lines.Add("- **Commit SHA:** ``$CommitSha``")
    [void]$lines.Add("- **Overall Conclusion:** ``$overallConclusion`` ($($runs.Count) workflows)")
    [void]$lines.Add('')
    [void]$lines.Add('| Workflow | Status | Conclusion | Run URL |')
    [void]$lines.Add('| :--- | :--- | :--- | :--- |')
    foreach ($r in ($runs | Sort-Object name)) {
        [void]$lines.Add("| $($r.name) | ``$($r.status)`` | ``$($r.conclusion)`` | $($r.html_url) |")
    }

    if (-not (Test-Path -LiteralPath $ReportOutDir)) {
        New-Item -ItemType Directory -LiteralPath $ReportOutDir -Force | Out-Null
    }
    $reportLatest = Join-Path $ReportOutDir 'CI-RUN-REPORT-latest.md'
    $reportArchive = Join-Path $ReportOutDir "CI-RUN-REPORT-$($CommitSha.Substring(0,8)).md"
    $reportText = ($lines -join "`n") + "`n"
    [System.IO.File]::WriteAllText($reportLatest, $reportText, [System.Text.UTF8Encoding]::new($false))
    [System.IO.File]::WriteAllText($reportArchive, $reportText, [System.Text.UTF8Encoding]::new($false))

    if ($allGreen) {
        Write-Ok "ALL $($runs.Count) workflow runs GREEN for $($CommitSha.Substring(0,8))!"
    } else {
        Write-Err "One or more workflow runs did not succeed. Report saved to: $reportLatest"
    }
    return $overallConclusion
}

function Process-SinglePatch([string]$FullPatchPath, [string]$StateFile, [string]$ReportOutDir) {
    $patchName = Split-Path -Leaf $FullPatchPath
    $actualHash = Get-FileSha256 $FullPatchPath
    $state = Load-StateMap $StateFile
    if ($state.ContainsKey($actualHash) -and $state[$actualHash] -eq 'success') {
        return $false
    }

    $expectedHash = Resolve-ExpectedSha256 $FullPatchPath
    if ([string]::IsNullOrWhiteSpace($expectedHash)) {
        Write-Err "Refusing to apply '$patchName': missing required SHA-256 sidecar (.sha256) or -ExpectedSha256."
        Save-StateEntry -StateFile $StateFile -Hash $actualHash -Status 'failed-missing-sha256'
        return $false
    }
    if ($actualHash -ne $expectedHash) {
        Write-Err "SHA-256 mismatch for '$patchName'! Expected $expectedHash, got $actualHash."
        Save-StateEntry -StateFile $StateFile -Hash $actualHash -Status 'failed-sha256-mismatch'
        return $false
    }

    Write-Info "Verified patch '$patchName' (SHA-256: $($actualHash.Substring(0,12))...)"
    Push-Location -LiteralPath $RepoPath
    try {
        $dirty = @(git status --porcelain)
        Assert-ExitCode 'git status'
        if ($dirty.Count -gt 0) {
            Write-Warn 'Repository has uncommitted changes. Skipping automatic apply until working tree is clean.'
            return $false
        }

        Write-Info "Fetching origin/$BaseBranch..."
        & git fetch origin $BaseBranch
        Assert-ExitCode 'git fetch'

        $branchName = "ci/consolidate-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
        & git -c core.autocrlf=false -c core.longpaths=true checkout -b $branchName "origin/$BaseBranch"
        Assert-ExitCode 'git checkout -b'

        Write-Info 'Running dry-run git apply --check --whitespace=error...'
        & git -c core.autocrlf=false -c core.longpaths=true apply --check --whitespace=error "$FullPatchPath"
        Assert-ExitCode 'git apply --check'

        $numstat = @(& git -c core.autocrlf=false -c core.longpaths=true apply --numstat "$FullPatchPath")
        Assert-ExitCode 'git apply --numstat'
        $paths = @($numstat | ForEach-Object {
            $parts = $_ -split "`t"
            if ($parts.Length -ge 3) { $parts[2].Trim() }
        } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($paths.Count -eq 0) {
            throw "Patch '$patchName' did not list any target files."
        }

        Write-Info "Applying patch ($($paths.Count) files)..."
        & git -c core.autocrlf=false -c core.longpaths=true apply --whitespace=error "$FullPatchPath"
        Assert-ExitCode 'git apply'

        Test-PowerShellAst -RelPaths $paths
        if ($DryRunBuild) {
            Invoke-DryRunBuildOnly
        }

        Write-Info 'Staging explicit patch paths (never git add -A)...'
        foreach ($p in $paths) {
            & git add -- "$p"
            Assert-ExitCode "git add $p"
        }

        $commitTitle = [System.IO.Path]::GetFileNameWithoutExtension($patchName)
        & git commit -m "AutoSync(CI): apply $commitTitle"
        Assert-ExitCode 'git commit'

        Write-Info "Pushing isolated branch origin/$branchName (never pushes to main)..."
        & git push -u origin $branchName
        Assert-ExitCode 'git push'

        $newSha = (& git rev-parse HEAD).Trim()
        Assert-ExitCode 'git rev-parse HEAD'

        if (Get-Command gh -ErrorAction SilentlyContinue) {
            & gh pr create --repo $RepoSlug --base $BaseBranch --head $branchName --title "AutoSync: $commitTitle" --body "Automated verified patch sync (SHA-256: ``$actualHash``). Merge only after all CI workflows pass."
            if ($LASTEXITCODE -ne 0) {
                Write-Warn "gh pr create returned exit code $LASTEXITCODE (PR may already exist or gh auth required)."
            }
        }

        $conclusion = Wait-And-ReportAllCiRuns -CommitSha $newSha -ReportOutDir $ReportOutDir -PatchName $patchName -CiBranch $branchName
        Save-StateEntry -StateFile $StateFile -Hash $actualHash -Status $conclusion
        return ($conclusion -eq 'success')
    } catch {
        Write-Err "Patch processing failed: $($_.Exception.Message)"
        Save-StateEntry -StateFile $StateFile -Hash $actualHash -Status 'failed'
        throw
    } finally {
        Pop-Location
    }
}

# --- Main Entry ---
if (-not (Test-Path -LiteralPath (Join-Path $RepoPath '.git'))) {
    Write-Err "RepoPath '$RepoPath' is not a Git repository."
    exit 1
}

$stateFile = Join-Path $RepoPath '.git\magen-applied-patches.json'
$reportDir = Join-Path $PatchFolder 'CI-Reports'

Write-Info "Repo:        $RepoPath"
Write-Info "PatchFolder: $PatchFolder"
Write-Info "ReportsDir:  $reportDir"
Write-Info "BaseBranch:  $BaseBranch (always pushes to isolated ci/consolidate-* branch)"

if (-not [string]::IsNullOrWhiteSpace($PatchFile)) {
    if (-not (Test-Path -LiteralPath $PatchFile)) {
        Write-Err "PatchFile not found: $PatchFile"
        exit 1
    }
    $ok = Process-SinglePatch -FullPatchPath (Resolve-Path -LiteralPath $PatchFile).Path -StateFile $stateFile -ReportOutDir $reportDir
    if (-not $ok) { exit 1 }
    exit 0
}

do {
    $patches = @(Get-ChildItem -LiteralPath $PatchFolder -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like 'Magen-*.patch' -or $_.Name -like 'Magen-*.patch.raw' } |
        Sort-Object LastWriteTime)
    $didWork = $false
    foreach ($p in $patches) {
        if (Process-SinglePatch -FullPatchPath $p.FullName -StateFile $stateFile -ReportOutDir $reportDir) {
            $didWork = $true
        }
    }
    if (-not $Watch) {
        if (-not $didWork) {
            Write-Info "No new unapplied verified Magen-*.patch(.raw) files found in '$PatchFolder'."
        }
        break
    }
    Start-Sleep -Seconds $PollSeconds
} while ($true)
