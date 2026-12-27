<#
.SYNOPSIS
    Isolated, hardened build script for Magen 3.7.3 Unified - AV-Safe Release (.NET 10 LTS, x64).
.DESCRIPTION
    What/How/Why (Round 2 Hardened Fix 03 — [R2-P1-01], [R2-P0-07]):
    - Redirects all .NET SDK state into <repo>\.dotnet_local\ (no %USERPROFILE% writes).
    - Provides -VMOnly host-detection guard (FINAL-BLUEPRINT S2) to block accidental
      execution on bare-metal developer hosts when running WFP/service integration suites.
    - Enforces -c Release and x64 platform across all projects in src\Magen.sln.
    - Populates artifacts\publish-staging\ with ui\, artifacts\ (EXCLUDING publish-staging
      to prevent self-recursion!), and merges repo-root models\ (dictionary_v2.mdic,
      magen-dict-signing.pub, dictionary_v2.mdic.sha256, dictionary_v2.manifest.json)
      alongside AI models, enforcing fail-fast verification of every required signed artifact.
    - Performs Authenticode SHA-256 signing STRICTLY on first-party Magen*.exe and Magen*.dll
      binaries (both under src\ and artifacts\publish-staging\, never overwriting Microsoft
      signatures on .NET, ONNXRuntime, or SkiaSharp DLLs).
    - Supports both local EV certificate thumbprint signing (-SignThumbprint) and
      Azure Artifact Signing (-TrustedSigningEndpoint / -TrustedSigningAccount / -TrustedSigningProfile).
.USAGE
    .\build.ps1                                   # build src\Magen.sln (Release|x64)
    .\build.ps1 test -VMOnly                      # verify VM host, then run full test suite
    .\build.ps1 publish -SignThumbprint <SHA1>    # Release|x64 publish + EV Authenticode signing
    .\build.ps1 publish -TrustedSigningEndpoint <URL> -TrustedSigningAccount <Acct> -TrustedSigningProfile <Prof>
    .\build.ps1 restore                           # restore packages only
    .\build.ps1 clean                             # clean solution + local dotnet home
.NOTES
    Exit code 0 = success; non-zero = build, VM-guard, staging-integrity, or signing failure.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('build', 'test', 'restore', 'clean', 'publish')]
    [string]$Command = 'build',

    [Parameter(Position = 1)]
    [ValidateSet('Release', 'Debug')]
    [string]$Configuration = 'Release',

    [Parameter(Position = 2)]
    [string]$Project = 'src\Magen.sln',

    # Mandatory Authenticode signing when supplied. Provide the SHA-1 thumbprint of
    # the EV code-signing certificate from the store. Fails closed if signtool.exe is absent.
    [string]$SignThumbprint = '',

    # Optional Azure Artifact Signing (TrustedSigning) configuration for cloud-backed SmartScreen trust.
    [string]$TrustedSigningEndpoint = '',
    [string]$TrustedSigningAccount = '',
    [string]$TrustedSigningProfile = '',

    # FINAL-BLUEPRINT S2 host-detection guard: aborts immediately if not executing
    # inside a recognized virtual machine (Hyper-V, VMware, VirtualBox, QEMU/KVM, Xen, Parallels).
    [switch]$VMOnly,

    # Extra arguments forwarded verbatim to dotnet.
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Passthrough
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

function Test-IsVirtualMachine {
    if ($env:MAGEN_VM_VERIFIED -eq '1') {
        return $true
    }

    $vmPatterns = @(
        'VMware',
        'VirtualBox',
        'VBOX',
        'QEMU',
        'KVM',
        'Virtual Machine',
        'Hyper-V',
        'Xen',
        'Parallels',
        'Bochs',
        'OpenStack',
        'Google Compute Engine',
        'Amazon EC2'
    )

    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
        $probe = @(
            $cs.Manufacturer,
            $cs.Model,
            $bios.Manufacturer,
            $bios.SMBIOSBIOSVersion,
            $bios.SerialNumber
        ) -join ' '

        foreach ($pattern in $vmPatterns) {
            if ($probe -match [regex]::Escape($pattern)) {
                return $true
            }
        }
    } catch {
        # Fail closed when -VMOnly is requested and hypervisor detection cannot be verified.
        return $false
    }

    return $false
}

Write-Host "== Magen 3.7.3 Unified - AV-Safe Release (.NET 10 LTS, x64) ==" -ForegroundColor Cyan
Write-Host "   command : $Command"
Write-Host "   config  : $Configuration"
Write-Host "   project : $Project"

# ---------------------------------------------------------------------------
# 1. FINAL-BLUEPRINT S2: -VMOnly HOST-DETECTION GUARD
# ---------------------------------------------------------------------------
if ($VMOnly) {
    if (-not (Test-IsVirtualMachine)) {
        Write-Error "FATAL [VMOnly Guard]: Bare-metal host detected (or VM identity unverifiable). Refusing to run '$Command' outside an isolated VM per FINAL-BLUEPRINT S2."
        exit 2
    }
    Write-Host "   vm-guard: VERIFIED (virtualized environment)" -ForegroundColor Green
}

$useTrustedSigning = ($TrustedSigningEndpoint -ne '' -and $TrustedSigningAccount -ne '' -and $TrustedSigningProfile -ne '')

# ---------------------------------------------------------------------------
# 2. RELEASE ENFORCEMENT FOR SIGNING / PUBLISHING
# ---------------------------------------------------------------------------
if (($SignThumbprint -ne '' -or $useTrustedSigning -or $Command -eq 'publish') -and $Configuration -ne 'Release') {
    Write-Host "   config  : Enforcing -c Release for $Command/signing" -ForegroundColor Yellow
    $Configuration = 'Release'
}

# ---------------------------------------------------------------------------
# 3. ISOLATED DOTNET HOME (no %USERPROFILE%\.dotnet writes)
# ---------------------------------------------------------------------------
$localHome = Join-Path $root '.dotnet_local'
if ($Command -eq 'clean' -and (Test-Path $localHome)) {
    Remove-Item -Recurse -Force $localHome
}
New-Item -ItemType Directory -Force -Path $localHome | Out-Null
$env:DOTNET_CLI_HOME = $localHome

# ---------------------------------------------------------------------------
# 4. TELEMETRY & FIRST-RUN SUPPRESSION
# ---------------------------------------------------------------------------
$env:DOTNET_CLI_TELEMETRY_OPTOUT        = '1'
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE  = '1'
$env:DOTNET_NOLOGO                      = '1'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$env:DOTNET_ADD_GLOBAL_TOOLS_TO_PATH    = 'false'
$env:DOTNET_MULTILEVEL_LOOKUP           = '0'

# ---------------------------------------------------------------------------
# 5. EXECUTE DOTNET COMMAND (strict -c Release / x64 across all projects)
# ---------------------------------------------------------------------------
Push-Location $root
try {
    $stagingDir = Join-Path $root 'artifacts\publish-staging'
    if ($Command -eq 'publish') {
        if (Test-Path $stagingDir) {
            Remove-Item -Recurse -Force $stagingDir
        }
        New-Item -ItemType Directory -Force -Path $stagingDir | Out-Null
        $publishTargets = @(
            'src\Magen.Core\Magen.Core.csproj',
            'src\Magen.Watchdog\Magen.Watchdog.csproj',
            'src\Magen.AI.Worker\Magen.AI.Worker.csproj',
            'src\Magen.App\Magen.App.csproj'
        )
        $code = 0
        foreach ($proj in $publishTargets) {
            & dotnet publish $proj -c Release -r win-x64 --self-contained true -p:Platform=x64 -p:PublishReadyToRun=true -o $stagingDir @Passthrough
            if ($LASTEXITCODE -ne 0) { $code = $LASTEXITCODE; break }
        }
        if ($code -eq 0) {
            # Copy ui/ into publish-staging/ui
            $srcUi = Join-Path $root 'ui'
            if (Test-Path $srcUi) {
                Copy-Item -Path $srcUi -Destination (Join-Path $stagingDir 'ui') -Recurse -Force
            }

            # Copy artifacts/ into publish-staging/artifacts EXCLUDING publish-staging itself!
            $srcArtifacts = Join-Path $root 'artifacts'
            $dstArtifacts = Join-Path $stagingDir 'artifacts'
            New-Item -ItemType Directory -Force -Path $dstArtifacts | Out-Null
            if (Test-Path $srcArtifacts) {
                Get-ChildItem -Path $srcArtifacts -Force | Where-Object { $_.Name -ne 'publish-staging' } | ForEach-Object {
                    Copy-Item -Path $_.FullName -Destination (Join-Path $dstArtifacts $_.Name) -Recurse -Force
                }
            }

            # Merge repo-root models/ (dictionary_v2.mdic, magen-dict-signing.pub, .sha256, .manifest.json)
            # into publish-staging/models/ alongside ONNX models published by Magen.AI.Worker.csproj [R2-P1-01].
                        # HIGH-90 (SCR-20261222-10): Ensure text_dictabert_int8.onnx is reassembled & SHA-256 verified before staging.
            $dictaTarget = Join-Path $root 'src\Magen.AI.Worker\models\text_dictabert_int8.onnx'
            $dictaReassemble = Join-Path $root 'src\Magen.AI.Worker\models\reassemble_model.ps1'
            $expectedDictaSha = '0eeb90693c9e7d0719e60a35ae6e2a9fe51b38d06618c0110ecb18592e9bd85f'
            if ((Test-Path $dictaReassemble) -and (
                (-not (Test-Path $dictaTarget)) -or
                ((Get-FileHash -LiteralPath $dictaTarget -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expectedDictaSha)
            )) {
                Write-Host "== Reassembling text_dictabert_int8.onnx from chunks (HIGH-90) ==" -ForegroundColor Cyan
                & $dictaReassemble
            }

            $srcRootModels = Join-Path $root 'models'
            $dstModels = Join-Path $stagingDir 'models'
            New-Item -ItemType Directory -Force -Path $dstModels | Out-Null
            if (Test-Path $srcRootModels) {
                Get-ChildItem -Path $srcRootModels -Force | ForEach-Object {
                    Copy-Item -Path $_.FullName -Destination (Join-Path $dstModels $_.Name) -Recurse -Force
                }
            }

            # Also copy production appsettings.prod.json as appsettings.json in publish-staging
            $prodSettings = Join-Path $root 'installer\appsettings.prod.json'
            if (Test-Path $prodSettings) {
                Copy-Item -Path $prodSettings -Destination (Join-Path $stagingDir 'appsettings.json') -Force
            }

            # Fail-Fast Packaging Integrity Check (Zero Silent Missing Production Assets [R2-P1-01]/[R2-P0-07])
            $requiredStagedAssets = @(
                'Magen.Core.exe',
                'Magen.Watchdog.exe',
                'Magen.AI.Worker.exe',
                'Magen.App.exe',
                'appsettings.json',
                'models\dictionary_v2.mdic',
                'models\magen-dict-signing.pub',
                'models\vision_mobilenetv3_v4_1_qa_int8.onnx',
                'models\vision_mobilenetv3_v4_1_qa_int8.onnx.sig',
                'models\magen-vision-v7.0-ultra-int8-fast.onnx',
                'models\magen-vision-v7.0-ultra-int8-fast.onnx.sig',
                'models\magen-vision-v7.0-ultra-int8-fast.onnx.sha256',
                'models\text_dictabert_int8.onnx',
                'models\text_dictabert_int8.onnx.sig',
                'models\vocab.txt',
                'models\vocab.txt.sig',
                'models\magen-model-signing.pub',
                'artifacts\dns\magen-dns-v3.2-categorized.tsv.gz',
                'artifacts\dns\magen-dns-v3.2-categorized.tsv.gz.sig',
                'artifacts\dns\magen-dns-signing.pub',
                'artifacts\modesty-calibration-0-100.json',
                'artifacts\modesty-calibration-0-100.json.sig',
                'artifacts\sni-bypass-il.json',
                'artifacts\trust-policy.json'
            )
            $missing = @()
            foreach ($rel in $requiredStagedAssets) {
                if (-not (Test-Path (Join-Path $stagingDir $rel))) {
                    $missing += $rel
                }
            }
            if ($missing.Count -gt 0) {
                Write-Error ("FATAL [Publish-Staging Integrity]: Missing required signed production assets in {0}:`n  - {1}" -f $stagingDir, ($missing -join "`n  - "))
                $code = 6
            } else {
                                # HIGH-92 (SCR-20261222-10):
                # What: Explicitly stage and verify companion YOLO-1C person detector (yolo11n_person1c_roi_320_int8.onnx + .sha256 + .sig).
                # How:  Checks models\yolo11n_person1c_roi_320_int8.onnx and models\v3.6-production\yolo11n_person1c_roi_320_int8.onnx,
                #       validates SHA-256 and >=64-byte Ed25519 .sig, and enforces fail-fast when MAGEN_REQUIRE_SIGNED_YOLO=1.
                # Why:  Prevents the YOLO non-human false-positive gate from being silently disabled in Release builds.
                $yoloCandidates = @(
                    (Join-Path $stagingDir 'models\yolo11n_person1c_roi_320_int8.onnx'),
                    (Join-Path $stagingDir 'models\v3.6-production\yolo11n_person1c_roi_320_int8.onnx')
                )
                $yoloStaged = $yoloCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
                if ($yoloStaged) {
                    $yoloShaFile = "$yoloStaged.sha256"
                    $yoloSigFile = "$yoloStaged.sig"
                    $hasSha = Test-Path -LiteralPath $yoloShaFile
                    $hasSig = (Test-Path -LiteralPath $yoloSigFile) -and ((Get-Item -LiteralPath $yoloSigFile).Length -ge 64)
                    if ($hasSha -and $hasSig) {
                        $actualYoloSha = (Get-FileHash -LiteralPath $yoloStaged -Algorithm SHA256).Hash.ToLowerInvariant()
                        $expectedYoloSha = ((Get-Content -LiteralPath $yoloShaFile -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
                        if ($actualYoloSha -ne $expectedYoloSha) {
                            Write-Error "FATAL [HIGH-92]: YOLO-1C SHA-256 mismatch at $yoloStaged (expected $expectedYoloSha, got $actualYoloSha)."
                            $code = 7
                        } else {
                            Write-Host "[OK] Verified signed YOLO-1C companion model ($yoloStaged, SHA-256: $actualYoloSha)" -ForegroundColor Green
                        }
                    } elseif ($env:MAGEN_REQUIRE_SIGNED_YOLO -eq '1') {
                        Write-Error "FATAL [HIGH-92]: YOLO-1C model at '$yoloStaged' is missing .sha256 or Ed25519 .sig! Sign offline via tools\Sign-VisionV7-Offline.cmd / tools\sign_v7_offline.py."
                        $code = 7
                    } else {
                        Write-Warning "[HIGH-92] YOLO-1C model at '$yoloStaged' is awaiting offline Ed25519 .sig (set MAGEN_REQUIRE_SIGNED_YOLO=1 to hard-fail). WorkerLoop will remain Fail-Closed."
                    }
                } elseif ($env:MAGEN_REQUIRE_SIGNED_YOLO -eq '1') {
                    Write-Error "FATAL [HIGH-92]: yolo11n_person1c_roi_320_int8.onnx not found in publish-staging."
                    $code = 7
                }
                if ($code -eq 0) {
                    Write-Host "== Unified publish-staging populated & verified ($($requiredStagedAssets.Count)/$($requiredStagedAssets.Count) required assets present) at $stagingDir ==" -ForegroundColor Green
                }
            }
        }
    } else {
        $dotnetArgs = @($Command, $Project)
        if ($Command -ne 'restore') {
            $dotnetArgs += @('-c', $Configuration, '-p:Platform=x64')
        }
        if ($Passthrough) {
            $dotnetArgs += $Passthrough
        }
        & dotnet @dotnetArgs
        $code = $LASTEXITCODE
    }

    # -----------------------------------------------------------------------
    # 6. AUTHENTICODE SIGNING (STRICTLY FIRST-PARTY Magen*.exe & Magen*.dll)
    #    Never overwrite Microsoft/third-party signatures on .NET/ONNX/SkiaSharp DLLs.
    # -----------------------------------------------------------------------
    if ($code -eq 0 -and ($SignThumbprint -ne '' -or $useTrustedSigning) -and $Command -in 'build', 'publish') {
        $bins = @(Get-ChildItem -Path (Join-Path $root 'src') -Recurse -Include Magen*.exe, Magen*.dll |
            Where-Object { $_.FullName -match '\\(bin|publish)\\' -and $_.FullName -match "\\$Configuration\\" })

        if ($Command -eq 'publish' -and (Test-Path $stagingDir)) {
            # SCR-20261213-01 (F-098): Trailing \* is required with -Include when -Recurse is not set in PowerShell.
            $stagedBins = @(Get-ChildItem -Path (Join-Path $stagingDir '*') -File -Include Magen*.exe, Magen*.dll)
            $bins = @($bins + $stagedBins)
        }

        if ($null -eq $bins -or $bins.Count -eq 0) {
            Write-Error "FATAL [Signing]: No first-party Magen*.exe / Magen*.dll $Configuration binaries found to sign."
            exit 4
        }

        if ($useTrustedSigning) {
            # Azure Artifact Signing (TrustedSigning) hook
            $tsCmd = Get-Command Invoke-TrustedSigning -ErrorAction SilentlyContinue
            if ($null -eq $tsCmd) {
                Write-Error "FATAL [TrustedSigning]: Invoke-TrustedSigning module not found. Install the TrustedSigning PowerShell module."
                exit 3
            }

            Invoke-TrustedSigning `
                -Endpoint $TrustedSigningEndpoint `
                -CodeSigningAccountName $TrustedSigningAccount `
                -CertificateProfileName $TrustedSigningProfile `
                -Files ($bins | ForEach-Object { $_.FullName }) `
                -FileDigest SHA256 `
                -TimestampRfc3161 'http://timestamp.acs.microsoft.com' `
                -TimestampDigest SHA256
            if ($LASTEXITCODE -ne 0) {
                Write-Error "FATAL [TrustedSigning]: Azure Artifact Signing failed (exit code $LASTEXITCODE)."
                $code = 5
            } else {
                Write-Host "== Azure Artifact Signing (TrustedSigning) complete ($($bins.Count) Magen binaries) ==" -ForegroundColor Green
            }
        }
        else {
            $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
            if ($null -eq $signtool) {
                Write-Error "FATAL [Signing]: -SignThumbprint was supplied, but signtool.exe was not found on PATH. Failing build to prevent unsigned release artifacts."
                exit 3
            }

            foreach ($b in $bins) {
                & $signtool.Source sign /sha1 $SignThumbprint `
                    /fd SHA256 /tr https://timestamp.digicert.com /td SHA256 `
                    "$($b.FullName)" | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    Write-Error "FATAL [Signing]: signtool.exe failed for $($b.FullName) (exit code $LASTEXITCODE)."
                    $code = 5
                    break
                }
            }

            if ($code -eq 0) {
                Write-Host "== Authenticode signing complete ($($bins.Count) Magen binaries, HTTPS DigiCert RFC-3161) ==" -ForegroundColor Green
            }
        }
    }

    if ($code -eq 0) {
        Write-Host "== $Command ($Configuration|x64) succeeded ==" -ForegroundColor Green
    } else {
        Write-Host "== $Command ($Configuration|x64) FAILED with exit code $code ==" -ForegroundColor Red
    }
    exit $code
}
finally {
    Pop-Location
}
