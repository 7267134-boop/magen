<#
.SYNOPSIS
    Turnkey automated merge, verification, build, test, and VM-check pipeline for Magen 2.1.

.DESCRIPTION
    Merges all Magen 2.1 Google Drive release layers in exact precedence order into a single
    clean, build-ready workspace directory, eliminating manual file copying:
      Layer 1 : Base Release            (Magen 2.1 - Fixed Release)
      Layer 2a: QA-Verified v2.1        (QA-Verified-v2.1/*)
      Layer 2b: Final Sync Patches      (QA-Verified-v2.1/00-FINAL-SYNC-PATCHES/*)
      Layer 3 : v3 Dataset & Algos + QA (Magen-2.1-Dataset-And-Algorithms-v3/01..16)
      Layer 4 : Final Automation/Colab  (Magen-2.1-Final-Automation-And-Colab/*)

    After merging, verifies every copied file with SHA-256 source-to-destination checksums,
    prints a structured summary table, writes MERGE-MANIFEST-SHA256.json, and optionally
    executes build.ps1 build, build.ps1 test -VMOnly + pytest, and Verify-MagenVM.ps1.

.PARAMETER BaseDir
    Path to the base "Magen 2.1 - Fixed Release" folder. Defaults to auto-detection from
    the script directory (or its parent if the script runs from Magen-2.1-Final-Automation-And-Colab).

.PARAMETER QaVerifiedDir
    Path to the "QA-Verified-v2.1" overlay folder. Defaults to "<BaseDir>\QA-Verified-v2.1".

.PARAMETER V3Dir
    Path to the "Magen-2.1-Dataset-And-Algorithms-v3" overlay folder.
    Defaults to "<BaseDir>\Magen-2.1-Dataset-And-Algorithms-v3".

.PARAMETER AutomationDir
    Path to the "Magen-2.1-Final-Automation-And-Colab" overlay folder.
    Defaults to "<BaseDir>\Magen-2.1-Final-Automation-And-Colab".

.PARAMETER OutputDir
    Destination directory for the unified buildable Magen 2.1 tree.
    Defaults to "<ParentOfBaseDir>\Magen-2.1-Unified-Release".

.PARAMETER DryRun
    Prints the complete merge plan and summary without creating or modifying any files.

.PARAMETER Build
    Runs "<OutputDir>\build.ps1 build" after merging.

.PARAMETER Test
    Runs "<OutputDir>\build.ps1 test -VMOnly" and Python pytest suites after merging.

.PARAMETER VerifyVM
    Invokes Verify-MagenVM.ps1 after merging (and after Build/Test if also requested).

.PARAMETER CleanOutput
    Deletes an existing OutputDir before merging (guarded against wiping BaseDir or drive roots).

.PARAMETER ManifestPath
    Optional custom path for the SHA-256 JSON manifest. Defaults to "<OutputDir>\MERGE-MANIFEST-SHA256.json".

.EXAMPLE
    .\Merge-And-Build-Magen-Final.ps1 -DryRun

.EXAMPLE
    .\Merge-And-Build-Magen-Final.ps1 -BaseDir "D:\Magen 2.1 - Fixed Release" -OutputDir "D:\Magen-Final" -CleanOutput -Build -Test

.EXAMPLE
    .\Merge-And-Build-Magen-Final.ps1 -Build -Test -VerifyVM
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$BaseDir = "",

    [Parameter(Mandatory = $false)]
    [string]$QaVerifiedDir = "",

    [Parameter(Mandatory = $false)]
    [string]$V3Dir = "",

    [Parameter(Mandatory = $false)]
    [string]$AutomationDir = "",

    [Parameter(Mandatory = $false)]
    [string]$OutputDir = "",

    [Parameter(Mandatory = $false)]
    [switch]$DryRun,

    [Parameter(Mandatory = $false)]
    [switch]$Build,

    [Parameter(Mandatory = $false)]
    [switch]$Test,

    [Parameter(Mandatory = $false)]
    [switch]$VerifyVM,

    [Parameter(Mandatory = $false)]
    [switch]$CleanOutput,

    [Parameter(Mandatory = $false)]
    [string]$ManifestPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# ---------------------------------------------------------------------------
# Logging Helpers
# ---------------------------------------------------------------------------
function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host ("=" * 78) -ForegroundColor Cyan
    Write-Host ("  " + $Message) -ForegroundColor Cyan
    Write-Host ("=" * 78) -ForegroundColor Cyan
}

function Write-Info {
    param([string]$Message)
    Write-Host ("[INFO]  " + $Message) -ForegroundColor Gray
}

function Write-Ok {
    param([string]$Message)
    Write-Host ("[OK]    " + $Message) -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host ("[WARN]  " + $Message) -ForegroundColor Yellow
}

function Write-Err {
    param([string]$Message)
    Write-Host ("[ERROR] " + $Message) -ForegroundColor Red
}

# ---------------------------------------------------------------------------
# Path Normalization & Smart Default Resolution
# ---------------------------------------------------------------------------
function Resolve-NormalizedPath {
    param([string]$PathValue)
    if ([string]::IsNullOrWhiteSpace($PathValue)) {
        return ""
    }
    $full = [System.IO.Path]::GetFullPath($PathValue)
    return $full.TrimEnd('\', '/')
}

function Resolve-DefaultBaseDir {
    $candidates = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        $candidates.Add($PSScriptRoot)
        $parent = Split-Path -Path $PSScriptRoot -Parent
        if (-not [string]::IsNullOrWhiteSpace($parent)) {
            $candidates.Add($parent)
            $grandParent = Split-Path -Path $parent -Parent
            if (-not [string]::IsNullOrWhiteSpace($grandParent)) {
                $candidates.Add($grandParent)
            }
        }
    }
    $cwd = (Get-Location).Path
    $candidates.Add($cwd)
    $cwdParent = Split-Path -Path $cwd -Parent
    if (-not [string]::IsNullOrWhiteSpace($cwdParent)) {
        $candidates.Add($cwdParent)
    }

    foreach ($cand in $candidates) {
        if (-not (Test-Path -LiteralPath $cand -PathType Container)) {
            continue
        }
        $hasSrc = Test-Path -LiteralPath (Join-Path $cand "src") -PathType Container
        $hasBuild = Test-Path -LiteralPath (Join-Path $cand "build.ps1") -PathType Leaf
        $hasQa = Test-Path -LiteralPath (Join-Path $cand "QA-Verified-v2.1") -PathType Container
        $hasV3 = Test-Path -LiteralPath (Join-Path $cand "Magen-2.1-Dataset-And-Algorithms-v3") -PathType Container
        if (($hasSrc -and $hasBuild) -or ($hasSrc -and ($hasQa -or $hasV3))) {
            return (Resolve-NormalizedPath $cand)
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        return (Resolve-NormalizedPath $PSScriptRoot)
    }
    return (Resolve-NormalizedPath $cwd)
}

function Convert-ToRelativePosix {
    param(
        [string]$RootPath,
        [string]$FullPath
    )
    $rootNorm = (Resolve-NormalizedPath $RootPath) + [System.IO.Path]::DirectorySeparatorChar
    $fullNorm = Resolve-NormalizedPath $FullPath
    if ($fullNorm.StartsWith($rootNorm, [System.StringComparison]::OrdinalIgnoreCase)) {
        $rel = $fullNorm.Substring($rootNorm.Length)
    }
    else {
        $rel = [System.IO.Path]::GetFileName($fullNorm)
    }
    return $rel.Replace('\', '/')
}

function Test-IsSubPath {
    param(
        [string]$ParentPath,
        [string]$ChildPath
    )
    $p = (Resolve-NormalizedPath $ParentPath) + [System.IO.Path]::DirectorySeparatorChar
    $c = (Resolve-NormalizedPath $ChildPath) + [System.IO.Path]::DirectorySeparatorChar
    return $c.StartsWith($p, [System.StringComparison]::OrdinalIgnoreCase)
}

# ---------------------------------------------------------------------------
# Merge Plan State
# ---------------------------------------------------------------------------
# Keyed by lowercase relative POSIX path inside OutputDir so later layers cleanly
# override earlier layers while preserving full provenance history.
$script:PlanMap = [ordered]@{}
$script:PlanHistory = New-Object System.Collections.Generic.List[object]

function Resolve-ExistingTargetRelPath {
    <#
    .SYNOPSIS
        Prevents duplicate C# source files in subdirectories (which would cause CS0101).
        If a file with the same leaf name already exists uniquely under $PreferredDirRel,
        returns that exact existing relative path; otherwise returns "$PreferredDirRel/$LeafName".
    #>
    param(
        [string]$PreferredDirRel,
        [string]$LeafName
    )
    $dirClean = $PreferredDirRel.Trim('/').Replace('\', '/')
    $defaultRel = if ([string]::IsNullOrEmpty($dirClean)) { $LeafName } else { "$dirClean/$LeafName" }
    $defaultKey = $defaultRel.ToLowerInvariant()

    if ($script:PlanMap.Contains($defaultKey)) {
        return $script:PlanMap[$defaultKey].RelativeDest
    }

    if (-not [string]::IsNullOrEmpty($dirClean)) {
        $prefix = ($dirClean + "/").ToLowerInvariant()
        $leafLower = $LeafName.ToLowerInvariant()
        $matches = New-Object System.Collections.Generic.List[string]
        foreach ($entry in $script:PlanMap.Values) {
            $relLower = $entry.RelativeDest.ToLowerInvariant()
            if ($relLower.StartsWith($prefix) -and ([System.IO.Path]::GetFileName($relLower) -eq $leafLower)) {
                $matches.Add($entry.RelativeDest)
            }
        }
        if ($matches.Count -eq 1) {
            return $matches[0]
        }
    }

    return $defaultRel
}

function Register-PlannedFile {
    param(
        [string]$Layer,
        [int]$Precedence,
        [string]$SourcePath,
        [string]$RelativeDest,
        [string]$RuleNote = ""
    )
    $relNorm = $RelativeDest.TrimStart('/', '\').Replace('\', '/')
    $key = $relNorm.ToLowerInvariant()
    $action = "CREATE"
    $previousLayer = ""

    if ($script:PlanMap.Contains($key)) {
        $action = "OVERLAY"
        $previousLayer = $script:PlanMap[$key].Layer
    }

    $fileInfo = Get-Item -LiteralPath $SourcePath
    $record = [PSCustomObject]@{
        Layer         = $Layer
        Precedence    = $Precedence
        Action        = $action
        PreviousLayer = $previousLayer
        SourcePath    = $fileInfo.FullName
        RelativeDest  = $relNorm
        SizeBytes     = $fileInfo.Length
        RuleNote      = $RuleNote
        SourceSha256  = ""
        DestSha256    = ""
        Verified      = $false
    }

    $script:PlanMap[$key] = $record
    $script:PlanHistory.Add($record)
}

function Get-FilesRecursiveSafe {
    param(
        [string]$RootDir,
        [string[]]$ExcludedDirNames = @(),
        [string[]]$ExcludedFullPaths = @()
    )
    $results = New-Object System.Collections.Generic.List[System.IO.FileInfo]
    if (-not (Test-Path -LiteralPath $RootDir -PathType Container)) {
        return $results
    }

    $exclNamesLower = @{}
    foreach ($n in $ExcludedDirNames) {
        $exclNamesLower[$n.ToLowerInvariant()] = $true
    }
    $exclPathsNorm = New-Object System.Collections.Generic.List[string]
    foreach ($p in $ExcludedFullPaths) {
        if (-not [string]::IsNullOrWhiteSpace($p)) {
            $exclPathsNorm.Add((Resolve-NormalizedPath $p))
        }
    }

    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push((Resolve-NormalizedPath $RootDir))

    while ($stack.Count -gt 0) {
        $current = $stack.Pop()

        $skipDir = $false
        foreach ($ep in $exclPathsNorm) {
            if ($current.Equals($ep, [System.StringComparison]::OrdinalIgnoreCase)) {
                $skipDir = $true
                break
            }
        }
        if ($skipDir) { continue }

        $dirs = Get-ChildItem -LiteralPath $current -Directory -Force -ErrorAction SilentlyContinue
        foreach ($d in $dirs) {
            if ($exclNamesLower.ContainsKey($d.Name.ToLowerInvariant())) {
                continue
            }
            $stack.Push($d.FullName)
        }

        $files = Get-ChildItem -LiteralPath $current -File -Force -ErrorAction SilentlyContinue
        foreach ($f in $files) {
            $results.Add($f)
        }
    }

    return $results
}

# ---------------------------------------------------------------------------
# Layer Planning Functions
# ---------------------------------------------------------------------------
function Add-Layer1Base {
    param(
        [string]$Root,
        [string[]]$ExcludedFullPaths
    )
    Write-Info "Scanning Layer 1 (Base Release): $Root"
    $excludedDirNames = @(
        ".git", ".vs", ".vscode", "bin", "obj", "TestResults",
        "__pycache__", ".pytest_cache", "node_modules",
        "QA-Verified-v2.1",
        "Magen-2.1-Dataset-And-Algorithms-v3",
        "Magen-2.1-Final-Automation-And-Colab",
        "Hebrew-Documentation"
    )
    $files = Get-FilesRecursiveSafe -RootDir $Root -ExcludedDirNames $excludedDirNames -ExcludedFullPaths $ExcludedFullPaths
    foreach ($f in $files) {
        $rel = Convert-ToRelativePosix -RootPath $Root -FullPath $f.FullName
        Register-PlannedFile -Layer "L1-Base" -Precedence 1 -SourcePath $f.FullName -RelativeDest $rel -RuleNote "Base tree"
    }
    Write-Ok ("Layer 1 queued: {0} files" -f $files.Count)
}

function Add-Layer2aQaVerified {
    param([string]$QaRoot)
    if (-not (Test-Path -LiteralPath $QaRoot -PathType Container)) {
        Write-Warn "Layer 2a skipped (folder not found): $QaRoot"
        return
    }
    Write-Info "Scanning Layer 2a (QA-Verified-v2.1): $QaRoot"

    $folderMap = [ordered]@{
        "Magen.Core"                = "src/Magen.Core"
        "Magen.Shared"              = "src/Magen.Shared"
        "Magen.FastPath"            = "src/Magen.FastPath"
        "Magen.Interception"        = "src/Magen.Interception"
        "Magen.Interception-Native" = "src/Magen.Interception/Native"
        "Magen.Inspect"             = "src/Magen.Inspect"
        "Magen.Inspect-MitmProxy"   = "src/Magen.Inspect/MitmProxy"
        "Magen.App"                 = "src/Magen.App"
        "Magen.AI"                  = "src/Magen.AI"
        "Magen.AI.Worker"           = "src/Magen.AI.Worker"
        "Magen.Watchdog"            = "src/Magen.Watchdog"
        "Magen.Tests"               = "tests/Magen.Tests"
        "installer"                 = "installer"
        "ui"                        = "ui"
        "magen_annotator"           = "magen_annotator"
        "Modesty-Calibration-0-100" = "training/modesty-calibration"
    }

    $count = 0
    foreach ($kv in $folderMap.GetEnumerator()) {
        $subDir = Join-Path $QaRoot $kv.Key
        if (-not (Test-Path -LiteralPath $subDir -PathType Container)) {
            continue
        }
        $targetBase = $kv.Value
        $files = Get-FilesRecursiveSafe -RootDir $subDir -ExcludedDirNames @("bin", "obj", "__pycache__", ".pytest_cache")
        foreach ($f in $files) {
            $relSub = Convert-ToRelativePosix -RootPath $subDir -FullPath $f.FullName
            if ($relSub.Contains('/')) {
                $destRel = "$targetBase/$relSub"
            }
            else {
                $destRel = Resolve-ExistingTargetRelPath -PreferredDirRel $targetBase -LeafName $f.Name
            }
            Register-PlannedFile -Layer "L2a-QA-Verified" -Precedence 2 -SourcePath $f.FullName -RelativeDest $destRel -RuleNote ("QA folder: " + $kv.Key)
            $count++
        }
    }

    # Handle scripts-tools-training-artifacts bundle with extension/prefix routing
    $bundleDir = Join-Path $QaRoot "scripts-tools-training-artifacts"
    if (Test-Path -LiteralPath $bundleDir -PathType Container) {
        $bundleFiles = Get-FilesRecursiveSafe -RootDir $bundleDir -ExcludedDirNames @("__pycache__")
        foreach ($f in $bundleFiles) {
            $relSub = Convert-ToRelativePosix -RootPath $bundleDir -FullPath $f.FullName
            $destRel = $null
            if ($relSub -match '^(scripts|tools|training|artifacts)/') {
                $destRel = $relSub
            }
            else {
                # Check if an existing file with this exact name lives in scripts/tools/training/artifacts
                $matchedExisting = $null
                foreach ($bucket in @("scripts", "tools", "training", "artifacts")) {
                    $cand = Resolve-ExistingTargetRelPath -PreferredDirRel $bucket -LeafName $f.Name
                    if ($script:PlanMap.Contains($cand.ToLowerInvariant())) {
                        $matchedExisting = $cand
                        break
                    }
                }
                if ($null -ne $matchedExisting) {
                    $destRel = $matchedExisting
                }
                else {
                    switch ($f.Extension.ToLowerInvariant()) {
                        ".ps1"  { $destRel = "scripts/$($f.Name)" }
                        ".py"   { $destRel = "training/$($f.Name)" }
                        ".json" { $destRel = "artifacts/$($f.Name)" }
                        ".onnx" { $destRel = "artifacts/$($f.Name)" }
                        default { $destRel = "tools/$($f.Name)" }
                    }
                }
            }
            Register-PlannedFile -Layer "L2a-QA-Verified" -Precedence 2 -SourcePath $f.FullName -RelativeDest $destRel -RuleNote "QA bundle: scripts-tools-training-artifacts"
            $count++
        }
    }

    Write-Ok ("Layer 2a queued: {0} files" -f $count)
}

function Add-Layer2bFinalSyncPatches {
    param([string]$QaRoot)
    $patchDir = Join-Path $QaRoot "00-FINAL-SYNC-PATCHES"
    if (-not (Test-Path -LiteralPath $patchDir -PathType Container)) {
        Write-Warn "Layer 2b skipped (folder not found): $patchDir"
        return
    }
    Write-Info "Scanning Layer 2b (00-FINAL-SYNC-PATCHES): $patchDir"

    # Explicit filename renames & exact target mappings
    $explicitMap = @{
        "Magen.Core.Program.cs"    = "src/Magen.Core/Program.cs"
        "WinDivertBoundary.cs"     = "src/Magen.Interception/WinDivertBoundary.cs"
        "WorkerLoop.cs"            = "src/Magen.AI.Worker/WorkerLoop.cs"
        "InterceptionWireTests.cs" = "tests/Magen.Tests/InterceptionWireTests.cs"
        "Directory.Build.props"    = "src/Directory.Build.props"
        "Magen.sln"                = "src/Magen.sln"
        "global.json"              = "global.json"
        "build.ps1"                = "build.ps1"
    }

    $files = Get-FilesRecursiveSafe -RootDir $patchDir
    $count = 0
    foreach ($f in $files) {
        $nameLower = $f.Name.ToLowerInvariant()
        if ($explicitMap.ContainsKey($nameLower)) {
            $mapped = $explicitMap[$nameLower]
            $parentRel = (Split-Path -Path $mapped -Parent).Replace('\', '/')
            $leaf = Split-Path -Path $mapped -Leaf
            $destRel = Resolve-ExistingTargetRelPath -PreferredDirRel $parentRel -LeafName $leaf
            $note = "Sync patch explicit map"
        }
        elseif ($f.Extension.ToLowerInvariant() -eq ".md") {
            $destRel = "docs/sync-patches/$($f.Name)"
            $note = "Sync patch doc"
        }
        else {
            # Fallback: try matching an existing file in the repo by exact leaf name
            $destRel = Resolve-ExistingTargetRelPath -PreferredDirRel "" -LeafName $f.Name
            $note = "Sync patch root fallback"
        }
        Register-PlannedFile -Layer "L2b-Sync-Patches" -Precedence 3 -SourcePath $f.FullName -RelativeDest $destRel -RuleNote $note
        $count++
    }
    Write-Ok ("Layer 2b queued: {0} files" -f $count)
}

function Add-Layer3V3DatasetAndAlgos {
    param([string]$V3Root)
    if (-not (Test-Path -LiteralPath $V3Root -PathType Container)) {
        Write-Warn "Layer 3 skipped (folder not found): $V3Root"
        return
    }
    Write-Info "Scanning Layer 3 (Magen-2.1-Dataset-And-Algorithms-v3): $V3Root"

    # Ordered mapping table matching exact v3 subagent deliverables (01..16)
    $v3Rules = @(
        @{ Folder = "01-Halachic-100-Levels";        CodeDest = "artifacts/halachic";       DocDest = "docs/v3/01-Halachic-100-Levels"; CodeExts = @(".json", ".csv", ".yaml", ".yml") }
        @{ Folder = "02-Dataset-1M-Pipeline";        CodeDest = "training/dataset-1m";      DocDest = "docs/v3/02-Dataset-1M-Pipeline"; CodeExts = @(".py", ".json", ".txt", ".sh", ".ps1", ".yaml", ".yml") }
        @{ Folder = "03-Fast-NonAI-Engine";          CodeDest = "src/Magen.Inspect";        DocDest = "docs/v3/03-Fast-NonAI-Engine";   CodeExts = @(".cs") }
        @{ Folder = "04-Large-Scale-Calibration";    CodeDest = "training/calibration";     DocDest = "docs/v3/04-Large-Scale-Calibration"; CodeExts = @(".py", ".json", ".csv", ".txt") }
        @{ Folder = "05-Video-Stream-Bridge";        CodeDest = "src/Magen.Inspect";        DocDest = "docs/v3/05-Video-Stream-Bridge"; CodeExts = @(".cs") }
        @{ Folder = "06-Halachic-Policy-Binder";     CodeDest = "src/Magen.Shared";         DocDest = "docs/v3/06-Halachic-Policy-Binder"; CodeExts = @(".cs") }
        @{ Folder = "07-Hard-Negatives-20K";         CodeDest = "training/hard-negatives";  DocDest = "docs/v3/07-Hard-Negatives-20K";  CodeExts = @(".py", ".json", ".csv") }
        @{ Folder = "08-MobileNetV3-CPU-Trainer";    CodeDest = "training/mobilenetv3";     DocDest = "docs/v3/08-MobileNetV3-CPU-Trainer"; CodeExts = @(".py", ".json", ".txt", ".onnx") }
        @{ Folder = "09-Ed25519-Signing-Tool";       CodeDest = "tools/signing";            DocDest = "docs/v3/09-Ed25519-Signing-Tool"; CodeExts = @(".py", ".ps1", ".json") }
        @{ Folder = "10-UI-Halachic-100-Upgrade";    CodeDest = "ui";                       DocDest = "docs/v3/10-UI-Halachic-100-Upgrade"; CodeExts = @(".html", ".css", ".js", ".svg", ".json", ".png", ".ico") }
        @{ Folder = "11-WordPiece-DictaBERT-Bridge"; CodeDest = "src/Magen.AI.Worker";      DocDest = "docs/v3/11-WordPiece-DictaBERT-Bridge"; CodeExts = @(".cs", ".json", ".txt") }
        @{ Folder = "12-QA-Interception-Opt";        CodeDest = "src/Magen.Interception";   DocDest = "docs/v3/12-QA-Interception-Opt"; CodeExts = @(".cs") }
        @{ Folder = "13-QA-FastPath-Opt";            CodeDest = "src/Magen.FastPath";       DocDest = "docs/v3/13-QA-FastPath-Opt";     CodeExts = @(".cs") }
        @{ Folder = "14-QA-Mitm-Security";           CodeDest = "src/Magen.Inspect";        DocDest = "docs/v3/14-QA-Mitm-Security";    CodeExts = @(".cs") }
        @{ Folder = "15-QA-Core-Installer";          CodeDest = "installer";                DocDest = "docs/v3/15-QA-Core-Installer";   CodeExts = @(".iss", ".wxs", ".ps1", ".cs", ".xml", ".cmd", ".bat") }
        @{ Folder = "16-QA-New-Test-Suites";         CodeDest = "tests/Magen.Tests";        DocDest = "docs/v3/16-QA-New-Test-Suites";  CodeExts = @(".cs") }
    )

    $count = 0
    foreach ($rule in $v3Rules) {
        $subDir = Join-Path $V3Root $rule.Folder
        if (-not (Test-Path -LiteralPath $subDir -PathType Container)) {
            continue
        }
        $files = Get-FilesRecursiveSafe -RootDir $subDir -ExcludedDirNames @("bin", "obj", "__pycache__")
        foreach ($f in $files) {
            $ext = $f.Extension.ToLowerInvariant()
            $relSub = Convert-ToRelativePosix -RootPath $subDir -FullPath $f.FullName
            if ($rule.CodeExts -contains $ext) {
                if ($relSub.Contains('/')) {
                    $destRel = "$($rule.CodeDest)/$relSub"
                }
                else {
                    $destRel = Resolve-ExistingTargetRelPath -PreferredDirRel $rule.CodeDest -LeafName $f.Name
                }
                $note = "v3 code: $($rule.Folder)"
            }
            else {
                $destRel = "$($rule.DocDest)/$relSub"
                $note = "v3 doc/asset: $($rule.Folder)"
            }
            Register-PlannedFile -Layer "L3-V3-Overlay" -Precedence 4 -SourcePath $f.FullName -RelativeDest $destRel -RuleNote $note
            $count++
        }
    }

    Write-Ok ("Layer 3 queued: {0} files" -f $count)
}

function Add-Layer4AutomationAndColab {
    param([string]$AutoRoot)
    if (-not (Test-Path -LiteralPath $AutoRoot -PathType Container)) {
        Write-Warn "Layer 4 skipped (folder not found): $AutoRoot"
        return
    }
    Write-Info "Scanning Layer 4 (Magen-2.1-Final-Automation-And-Colab): $AutoRoot"

    $files = Get-FilesRecursiveSafe -RootDir $AutoRoot -ExcludedDirNames @("__pycache__", ".ipynb_checkpoints")
    $count = 0
    foreach ($f in $files) {
        $ext = $f.Extension.ToLowerInvariant()
        $relSub = Convert-ToRelativePosix -RootPath $AutoRoot -FullPath $f.FullName
        $destRel = ""
        switch ($ext) {
            ".ipynb" { $destRel = "training/colab/$relSub" }
            ".ps1"   {
                if ($f.Name.Equals("build.ps1", [System.StringComparison]::OrdinalIgnoreCase)) {
                    $destRel = "build.ps1"
                }
                elseif ($f.Name.Equals("Verify-MagenVM.ps1", [System.StringComparison]::OrdinalIgnoreCase)) {
                    $destRel = "installer/Verify-MagenVM.ps1"
                }
                else {
                    $destRel = "scripts/automation/$relSub"
                }
            }
            ".py"    { $destRel = "training/automation/$relSub" }
            ".json"  { $destRel = "artifacts/automation/$relSub" }
            default  { $destRel = "docs/automation/$relSub" }
        }
        Register-PlannedFile -Layer "L4-Automation" -Precedence 5 -SourcePath $f.FullName -RelativeDest $destRel -RuleNote "Automation/Colab layer"
        $count++
    }
    Write-Ok ("Layer 4 queued: {0} files" -f $count)
}

# ---------------------------------------------------------------------------
# Main Execution Flow
# ---------------------------------------------------------------------------
$startTime = Get-Date
Write-Step "MAGEN 2.1 - AUTOMATED MERGE, VERIFY, BUILD & RELEASE PIPELINE"

if ([string]::IsNullOrWhiteSpace($BaseDir)) {
    $BaseDir = Resolve-DefaultBaseDir
}
else {
    $BaseDir = Resolve-NormalizedPath $BaseDir
}

if (-not (Test-Path -LiteralPath $BaseDir -PathType Container)) {
    throw "BaseDir does not exist: $BaseDir"
}

if ([string]::IsNullOrWhiteSpace($QaVerifiedDir)) {
    $QaVerifiedDir = Resolve-NormalizedPath (Join-Path $BaseDir "QA-Verified-v2.1")
}
else {
    $QaVerifiedDir = Resolve-NormalizedPath $QaVerifiedDir
}

if ([string]::IsNullOrWhiteSpace($V3Dir)) {
    $V3Dir = Resolve-NormalizedPath (Join-Path $BaseDir "Magen-2.1-Dataset-And-Algorithms-v3")
}
else {
    $V3Dir = Resolve-NormalizedPath $V3Dir
}

if ([string]::IsNullOrWhiteSpace($AutomationDir)) {
    $AutomationDir = Resolve-NormalizedPath (Join-Path $BaseDir "Magen-2.1-Final-Automation-And-Colab")
}
else {
    $AutomationDir = Resolve-NormalizedPath $AutomationDir
}

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $baseParent = Split-Path -Path $BaseDir -Parent
    if ([string]::IsNullOrWhiteSpace($baseParent)) {
        $baseParent = $BaseDir
    }
    $OutputDir = Resolve-NormalizedPath (Join-Path $baseParent "Magen-2.1-Unified-Release")
}
else {
    $OutputDir = Resolve-NormalizedPath $OutputDir
}

if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
    $ManifestPath = Join-Path $OutputDir "MERGE-MANIFEST-SHA256.json"
}

Write-Info ("BaseDir       : {0}" -f $BaseDir)
Write-Info ("QaVerifiedDir : {0} (Exists={1})" -f $QaVerifiedDir, (Test-Path -LiteralPath $QaVerifiedDir -PathType Container))
Write-Info ("V3Dir         : {0} (Exists={1})" -f $V3Dir, (Test-Path -LiteralPath $V3Dir -PathType Container))
Write-Info ("AutomationDir : {0} (Exists={1})" -f $AutomationDir, (Test-Path -LiteralPath $AutomationDir -PathType Container))
Write-Info ("OutputDir     : {0}" -f $OutputDir)
Write-Info ("Mode          : {0}" -f $(if ($DryRun) { "DRY-RUN (no files written)" } else { "LIVE MERGE" }))

# Safety check: prevent OutputDir from being equal to BaseDir or a drive root
if ($OutputDir.Equals($BaseDir, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "OutputDir cannot be the same as BaseDir ($BaseDir). Specify a separate OutputDir."
}
$rootDrive = [System.IO.Path]::GetPathRoot($OutputDir).TrimEnd('\', '/')
if ($OutputDir.Equals($rootDrive, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to use a filesystem root as OutputDir: $OutputDir"
}
# What/How/Why (SCR-20261226-20, MED-128): Guard -CleanOutput against wiping source/overlay/script roots.
foreach ($protectedRoot in @($QaVerifiedDir, $V3Dir, $AutomationDir, $PSScriptRoot)) {
    if (-not [string]::IsNullOrWhiteSpace($protectedRoot) -and (Test-IsSubPath -ParentPath $OutputDir -ChildPath $protectedRoot)) {
        throw "Refusing to use OutputDir '$OutputDir' because it contains protected root '$protectedRoot'."
    }
}

# Build exact merge plan in strict precedence order
Write-Step "STAGE 1: COMPUTING PRECEDENCE MERGE PLAN"
$excludedFromBase = @($QaVerifiedDir, $V3Dir, $AutomationDir, $OutputDir)
Add-Layer1Base -Root $BaseDir -ExcludedFullPaths $excludedFromBase
Add-Layer2aQaVerified -QaRoot $QaVerifiedDir
Add-Layer2bFinalSyncPatches -QaRoot $QaVerifiedDir
Add-Layer3V3DatasetAndAlgos -V3Root $V3Dir
Add-Layer4AutomationAndColab -AutoRoot $AutomationDir

$finalEntries = @($script:PlanMap.Values | Sort-Object RelativeDest)
$overlayEntries = @($finalEntries | Where-Object { $_.Precedence -ge 2 })

Write-Info ("Total unique output files planned : {0}" -f $finalEntries.Count)
Write-Info ("Overlay/patch files (Layers 2-4)  : {0}" -f $overlayEntries.Count)

if ($DryRun) {
    Write-Step "DRY-RUN COPY PLAN (LAYERS 2-4 OVERLAYS & PATCHES)"
    if ($overlayEntries.Count -gt 0) {
        $overlayEntries |
            Select-Object Layer, Action, RelativeDest, SizeBytes, RuleNote |
            Format-Table -AutoSize
    }
    else {
        Write-Warn "No Layer 2-4 overlay files were found."
    }

    Write-Step "DRY-RUN LAYER SUMMARY"
    $finalEntries |
        Group-Object Layer |
        Select-Object @{Name = "Layer"; Expression = { $_.Name }},
                      @{Name = "FinalFiles"; Expression = { $_.Count }},
                      @{Name = "TotalKB"; Expression = { [math]::Round((($_.Group | Measure-Object SizeBytes -Sum).Sum / 1024.0), 1) }} |
        Format-Table -AutoSize

    Write-Ok "DryRun complete. Re-run without -DryRun to execute merge."
    exit 0
}

# ---------------------------------------------------------------------------
# Stage 2: Execute Copy & SHA-256 Verification
# ---------------------------------------------------------------------------
Write-Step "STAGE 2: EXECUTING MERGE & SHA-256 VERIFICATION"

if ($CleanOutput -and (Test-Path -LiteralPath $OutputDir -PathType Container)) {
    if (Test-IsSubPath -ParentPath $OutputDir -ChildPath $BaseDir) {
        throw "Refusing -CleanOutput because BaseDir is inside OutputDir."
    }
    Write-Warn "Cleaning existing OutputDir: $OutputDir"
    Remove-Item -LiteralPath $OutputDir -Recurse -Force
}

if (-not (Test-Path -LiteralPath $OutputDir -PathType Container)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$hashFailures = New-Object System.Collections.Generic.List[string]
$copiedCount = 0

foreach ($entry in $finalEntries) {
    $destFull = Join-Path $OutputDir ($entry.RelativeDest.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
    $destParent = Split-Path -Path $destFull -Parent
    if (-not (Test-Path -LiteralPath $destParent -PathType Container)) {
        New-Item -ItemType Directory -Path $destParent -Force | Out-Null
    }

    $srcHash = (Get-FileHash -LiteralPath $entry.SourcePath -Algorithm SHA256).Hash
    Copy-Item -LiteralPath $entry.SourcePath -Destination $destFull -Force
    $dstHash = (Get-FileHash -LiteralPath $destFull -Algorithm SHA256).Hash

    $entry.SourceSha256 = $srcHash
    $entry.DestSha256 = $dstHash
    $entry.Verified = ($srcHash -eq $dstHash)

    if (-not $entry.Verified) {
        $hashFailures.Add("$($entry.RelativeDest) (src=$srcHash dst=$dstHash)")
    }
    $copiedCount++
}

if ($hashFailures.Count -gt 0) {
    Write-Err ("SHA-256 verification FAILED on {0} file(s):" -f $hashFailures.Count)
    foreach ($fail in $hashFailures) {
        Write-Err ("  - " + $fail)
    }
    throw "Merge aborted due to SHA-256 verification failure."
}

Write-Ok ("Copied and SHA-256 verified {0} files with 0 mismatches." -f $copiedCount)

# Export JSON manifest
$manifestObj = [PSCustomObject]@{
    generatedUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    baseDir      = $BaseDir
    qaDir        = $QaVerifiedDir
    v3Dir        = $V3Dir
    autoDir      = $AutomationDir
    outputDir    = $OutputDir
    totalFiles   = $finalEntries.Count
    overlayFiles = $overlayEntries.Count
    sha256Passed = ($hashFailures.Count -eq 0)
    files        = @(
        $finalEntries | ForEach-Object {
            [PSCustomObject]@{
                layer        = $_.Layer
                action       = $_.Action
                relativeDest = $_.RelativeDest
                sizeBytes    = $_.SizeBytes
                sha256       = $_.DestSha256
                ruleNote     = $_.RuleNote
            }
        }
    )
}
$manifestJson = $manifestObj | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText($ManifestPath, $manifestJson, (New-Object System.Text.UTF8Encoding($false)))
Write-Ok "SHA-256 manifest written: $ManifestPath"

# Emit clean summary tables
Write-Step "MERGE SUMMARY TABLE (BY LAYER)"
$finalEntries |
    Group-Object Layer |
    Select-Object @{Name = "Layer"; Expression = { $_.Name }},
                  @{Name = "FinalFiles"; Expression = { $_.Count }},
                  @{Name = "Overlaid"; Expression = { (@($_.Group | Where-Object { $_.Action -eq "OVERLAY" })).Count }},
                  @{Name = "Created"; Expression = { (@($_.Group | Where-Object { $_.Action -eq "CREATE" })).Count }},
                  @{Name = "TotalKB"; Expression = { [math]::Round((($_.Group | Measure-Object SizeBytes -Sum).Sum / 1024.0), 1) }} |
    Format-Table -AutoSize

if ($overlayEntries.Count -gt 0) {
    Write-Step "MERGED OVERLAY & PATCH FILES (SHA-256 VERIFIED)"
    $overlayEntries |
        Select-Object Layer,
                      Action,
                      RelativeDest,
                      SizeBytes,
                      @{Name = "SHA256_16"; Expression = { $_.DestSha256.Substring(0, 16) }},
                      Verified |
        Format-Table -AutoSize
}

# ---------------------------------------------------------------------------
# Stage 3: Optional Build, Test, and VM Verification
# ---------------------------------------------------------------------------
$buildScript = Join-Path $OutputDir "build.ps1"

if ($Build) {
    Write-Step "STAGE 3A: BUILDING UNIFIED RELEASE (build.ps1 build)"
    if (-not (Test-Path -LiteralPath $buildScript -PathType Leaf)) {
        throw "build.ps1 not found in OutputDir: $buildScript"
    }
    Push-Location $OutputDir
    try {
        & $buildScript build
        if ($LASTEXITCODE -ne 0) {
            throw "build.ps1 build exited with code $LASTEXITCODE"
        }
        Write-Ok "build.ps1 build succeeded."
    }
    finally {
        Pop-Location
    }
}

if ($Test) {
    Write-Step "STAGE 3B: RUNNING TEST SUITES (build.ps1 test -VMOnly + pytest)"
    if (-not (Test-Path -LiteralPath $buildScript -PathType Leaf)) {
        throw "build.ps1 not found in OutputDir: $buildScript"
    }
    Push-Location $OutputDir
    try {
        & $buildScript test -VMOnly
        if ($LASTEXITCODE -ne 0) {
            throw "build.ps1 test -VMOnly exited with code $LASTEXITCODE"
        }
        Write-Ok ".NET xUnit test suite (VMOnly) succeeded."

        # Run pytest on Python test directories if present
        $pytestTargets = New-Object System.Collections.Generic.List[string]
        foreach ($candPyDir in @("magen_annotator", "training", "tools")) {
            $fullPyDir = Join-Path $OutputDir $candPyDir
            if (Test-Path -LiteralPath $fullPyDir -PathType Container) {
                $pyTests = Get-ChildItem -LiteralPath $fullPyDir -Recurse -File -Filter "test_*.py" -ErrorAction SilentlyContinue
                if ($null -ne $pyTests -and @($pyTests).Count -gt 0) {
                    $pytestTargets.Add($fullPyDir)
                }
            }
        }

        if ($pytestTargets.Count -gt 0) {
            $pytestCmd = Get-Command pytest -ErrorAction SilentlyContinue
            $pythonCmd = Get-Command python -ErrorAction SilentlyContinue
            if ($null -ne $pytestCmd) {
                Write-Info ("Running pytest on: " + ($pytestTargets -join ", "))
                & pytest @pytestTargets -q
                if ($LASTEXITCODE -ne 0) {
                    throw "pytest exited with code $LASTEXITCODE"
                }
                Write-Ok "pytest suites succeeded."
            }
            elseif ($null -ne $pythonCmd) {
                Write-Info ("Running python -m pytest on: " + ($pytestTargets -join ", "))
                & python -m pytest @pytestTargets -q
                if ($LASTEXITCODE -ne 0) {
                    throw "python -m pytest exited with code $LASTEXITCODE"
                }
                Write-Ok "python -m pytest suites succeeded."
            }
            else {
                Write-Warn "Neither pytest nor python was found on PATH; skipping Python tests."
            }
        }
        else {
            Write-Info "No test_*.py files found in OutputDir; skipping pytest."
        }
    }
    finally {
        Pop-Location
    }
}

if ($VerifyVM) {
    Write-Step "STAGE 3C: RUNNING VM VERIFICATION (Verify-MagenVM.ps1)"
    $verifyCandidates = @(
        (Join-Path $OutputDir "installer\Verify-MagenVM.ps1"),
        (Join-Path $OutputDir "scripts\Verify-MagenVM.ps1"),
        (Join-Path $OutputDir "Verify-MagenVM.ps1")
    )
    $verifyScript = $null
    foreach ($vc in $verifyCandidates) {
        if (Test-Path -LiteralPath $vc -PathType Leaf) {
            $verifyScript = $vc
            break
        }
    }
    if ($null -eq $verifyScript) {
        throw "Verify-MagenVM.ps1 was not found in installer/, scripts/, or OutputDir root."
    }
    Write-Info "Invoking: $verifyScript"
    Push-Location $OutputDir
    try {
        & $verifyScript
        if ($LASTEXITCODE -ne 0) {
            throw "Verify-MagenVM.ps1 exited with code $LASTEXITCODE"
        }
        Write-Ok "Verify-MagenVM.ps1 completed cleanly."
    }
    finally {
        Pop-Location
    }
}

$elapsed = (Get-Date) - $startTime
Write-Step ("PIPELINE COMPLETE ({0:N1}s) -> {1}" -f $elapsed.TotalSeconds, $OutputDir)
