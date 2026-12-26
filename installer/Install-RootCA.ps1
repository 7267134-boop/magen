<#
.SYNOPSIS
    Provisions or removes the Magen 3.7.3 Local Inspection Root CA with strict
    private-key isolation (locale-independent Well-Known SID ACLs).

.DESCRIPTION
    Install mode (default):
      1. Generates a 4096-bit RSA SHA-256 self-signed Root CA in LocalMachine\My
         using the Microsoft Software Key Storage Provider (CNG) with
         KeyExportPolicy = NonExportable.
      2. Locks the underlying CNG private key file under
         %ProgramData%\Microsoft\Crypto\Keys\ (or MachineKeys fallback) using
         icacls.exe with locale-independent Well-Known SIDs so ONLY
         NT AUTHORITY\SYSTEM (*S-1-5-18) has access on both Hebrew and English Windows.
      3. Exports ONLY the public certificate (DER .cer, zero private key bytes)
         and installs that public-only certificate into LocalMachine\Root.
      4. Persists the CA thumbprint under HKLM:\SOFTWARE\Magen.

    Uninstall mode (-Uninstall):
      Idempotently removes the public certificate from LocalMachine\Root,
      removes the private-key certificate and CNG key container from
      LocalMachine\My (reclaiming ownership via takeown.exe if needed), deletes
      the exported public .cer file, and cleans up the registry thumbprint entry.

.PARAMETER Uninstall
    Removes the Magen Root CA from LocalMachine\Root and LocalMachine\My.

.PARAMETER SubjectName
    X.500 Distinguished Name for the Root CA certificate.

.PARAMETER ValidityYears
    Certificate lifetime in years (default: 10).

.PARAMETER CertExportDir
    Directory for storing the public-only .cer file (default: %ProgramData%\Magen\certs).

.EXAMPLE
    .\Install-RootCA.ps1
    .\Install-RootCA.ps1 -Uninstall
#>

#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [switch]$Uninstall,
    # HIGH-89 (SCR-20261222-10): Match CertificateAuthority.CaCommonName ("Magen Local Filtering CA") exactly.
    [string]$SubjectName   = "CN=Magen Local Filtering CA",
    [string]$FriendlyName  = "Magen Local Filtering CA",
    [int]$ValidityYears    = 10,
    [string]$CertExportDir = (Join-Path $env:ProgramData "Magen\certs")
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RegistryPath  = "HKLM:\SOFTWARE\Magen"
$PublicCerPath = Join-Path $CertExportDir "magen-root-ca.cer"

# Locale-independent Windows Well-Known SIDs (work identically on Hebrew, English, etc.)
$SidSystem             = "*S-1-5-18"      # NT AUTHORITY\SYSTEM
$SidAdministrators     = "*S-1-5-32-544"  # BUILTIN\Administrators
$SidUsers              = "*S-1-5-32-545"  # BUILTIN\Users
$SidAuthenticatedUsers = "*S-1-5-11"      # NT AUTHORITY\Authenticated Users
$SidEveryone           = "*S-1-1-0"       # Everyone

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    Write-Output "[$ts] [$Level] [Install-RootCA] $Message"
}

function Get-PrivateKeyFilePath {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)

    # 1. Resolve CNG Key Storage Provider unique key container name
    $cngUniqueName = $null
    $rsa = $null
    try {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
        if ($null -ne $rsa -and $rsa -is [System.Security.Cryptography.RSACng]) {
            $cngUniqueName = $rsa.Key.UniqueName
        }
    } catch {
        # Fall through to ECDSA / legacy lookup
    } finally {
        if ($null -ne $rsa) {
            $rsa.Dispose()
        }
    }

    if (-not $cngUniqueName) {
        $ecdsa = $null
        try {
            $ecdsa = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate)
            if ($null -ne $ecdsa -and $ecdsa -is [System.Security.Cryptography.ECDsaCng]) {
                $cngUniqueName = $ecdsa.Key.UniqueName
            }
        } catch {
            # Fall through to legacy CryptoAPI
        } finally {
            if ($null -ne $ecdsa) {
                $ecdsa.Dispose()
            }
        }
    }

    if ($cngUniqueName) {
        $cngPath = Join-Path $env:ProgramData "Microsoft\Crypto\Keys\$cngUniqueName"
        if (Test-Path -LiteralPath $cngPath) {
            return $cngPath
        }
    }

    # 2. Fallback: Legacy CryptoAPI MachineKeys path (wrapped for CNG certs under StrictMode)
    try {
        if ($Certificate.PrivateKey -and $Certificate.PrivateKey.CspKeyContainerInfo) {
            $legacyUniqueName = $Certificate.PrivateKey.CspKeyContainerInfo.UniqueKeyContainerName
            if ($legacyUniqueName) {
                $legacyPath = Join-Path $env:ProgramData "Microsoft\Crypto\RSA\MachineKeys\$legacyUniqueName"
                if (Test-Path -LiteralPath $legacyPath) {
                    return $legacyPath
                }
            }
        }
    } catch {
        # Fall through to certutil lookup for SYSTEM-ACL'd CNG keys
    }

    # 3. Fallback: Resolve SYSTEM-ACL'd CNG UniqueContainerName via certutil without opening private key handle
    try {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        try {
            $cuOut = @(& certutil.exe -store My $Certificate.Thumbprint 2>&1)
        } finally {
            $ErrorActionPreference = $prevEap
        }
        $cuLine = $cuOut | Where-Object { $_ -match 'Unique container name:\s*(.+)$' } | Select-Object -First 1
        if ($cuLine -and $cuLine -match 'Unique container name:\s*(.+)$') {
            $cuName = $Matches[1].Trim()
            $cuPath = Join-Path $env:ProgramData "Microsoft\Crypto\Keys\$cuName"
            if (Test-Path -LiteralPath $cuPath) {
                return $cuPath
            }
        }
    } catch {
        # Throw explicit diagnostic below
    }

    throw "Unable to locate CNG or MachineKeys private key file for certificate thumbprint $($Certificate.Thumbprint)."
}

function Protect-PrivateKeyFileSystemOnly {
    param([string]$KeyFilePath)

    Write-Log "Hardening private key ACL (SYSTEM-only via SIDs) on: $KeyFilePath"

    # Strip inherited ACLs, grant ONLY NT AUTHORITY\SYSTEM (*S-1-5-18) Full Control,
    # and explicitly remove Administrators, Users, Authenticated Users, and Everyone.
    $icaclsArgs = @(
        $KeyFilePath,
        "/inheritance:r",
        "/grant:r", "${SidSystem}:(F)",
        "/remove:g", $SidAdministrators,
        "/remove:g", $SidUsers,
        "/remove:g", $SidAuthenticatedUsers,
        "/remove:g", $SidEveryone
    )

    # What/How/Why (SCR-20261226-20, MED-129): Switch ErrorActionPreference temporarily to Continue around native
    # icacls 2>&1 so PowerShell 5.1 does not abort on stderr before checking $LASTEXITCODE.
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = @(& icacls.exe @icaclsArgs 2>&1)
        $ec = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if ($ec -ne 0) {
        throw "icacls failed (exit $ec) while locking '$KeyFilePath': $($output -join ' | ')"
    }

    Write-Log "Private key ACL locked to NT AUTHORITY\SYSTEM (*S-1-5-18) only."
}

function Install-PublicCertToRootStore {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$SourceCert)

    if (-not (Test-Path -LiteralPath $CertExportDir)) {
        New-Item -ItemType Directory -Path $CertExportDir -Force | Out-Null
    }

    # Export ONLY the public certificate (DER X.509, zero private key material)
    $publicBytes = $SourceCert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
    [System.IO.File]::WriteAllBytes($PublicCerPath, $publicBytes)

    # Re-instantiate from public DER bytes to guarantee HasPrivateKey == false
    $publicCert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($publicBytes)
    if ($publicCert.HasPrivateKey) {
        throw "Security invariant violated: public certificate object unexpectedly reports HasPrivateKey=true."
    }

    $rootStore = [System.Security.Cryptography.X509Certificates.X509Store]::new(
        [System.Security.Cryptography.X509Certificates.StoreName]::Root,
        [System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine
    )
    try {
        $rootStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        $existing = $rootStore.Certificates.Find(
            [System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,
            $publicCert.Thumbprint,
            $false
        )
        if ($existing.Count -eq 0) {
            $rootStore.Add($publicCert)
            Write-Log "Installed public-only Root CA certificate ($($publicCert.Thumbprint)) into LocalMachine\Root."
        } else {
            Write-Log "Public Root CA certificate ($($publicCert.Thumbprint)) is already present in LocalMachine\Root."
        }
    } finally {
        $rootStore.Close()
        $publicCert.Dispose()
    }
}

function Invoke-InstallRootCA {
    Write-Log "Starting Magen Root CA provisioning..."

    # Check for existing valid Magen Root CA in LocalMachine\My
    # CrossWave F-09: Verify BasicConstraints (CA=true, pathlength=0) and RSA KeySize >= 4096 before reuse.
    $existingCert = Get-ChildItem -Path "Cert:\LocalMachine\My" |
        Where-Object {
            if ($_.Subject -ne $SubjectName -or -not $_.HasPrivateKey -or $_.NotAfter -le (Get-Date).AddDays(30)) {
                return $false
            }
            $bc = $_.Extensions | Where-Object { $_.Oid.Value -eq "2.5.29.19" } | Select-Object -First 1
            $bcTyped = $bc -as [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]
            $bcValid = ($null -ne $bcTyped) -and $bcTyped.CertificateAuthority -and $bcTyped.HasPathLengthConstraint -and ($bcTyped.PathLengthConstraint -eq 0)
            $rsaKey = $null
            try {
                $rsaKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($_)
                $keyValid = ($null -ne $rsaKey) -and ($rsaKey.KeySize -ge 4096)
            } finally {
                if ($null -ne $rsaKey) { $rsaKey.Dispose() }
            }
            return $bcValid -and $keyValid
        } |
        Sort-Object -Property NotAfter -Descending |
        Select-Object -First 1

    if ($null -ne $existingCert) {
        Write-Log "Found existing valid Root CA in LocalMachine\My (Thumbprint: $($existingCert.Thumbprint)). Verifying isolation and trust."
        $caCert = $existingCert
    } else {
        Write-Log "Generating new 4096-bit RSA SHA-256 Root CA in LocalMachine\My..."
        # HIGH-89 (SCR-20261222-10): Enforce leaf-only BasicConstraints (pathlength=0), matching CertificateAuthority.cs.
        $caCert = New-SelfSignedCertificate `
            -CertStoreLocation "Cert:\LocalMachine\My" `
            -Subject $SubjectName `
            -FriendlyName $FriendlyName `
            -KeyAlgorithm RSA `
            -KeyLength 4096 `
            -HashAlgorithm SHA256 `
            -Provider "Microsoft Software Key Storage Provider" `
            -KeyUsage CertSign, CRLSign, DigitalSignature `
            -KeyExportPolicy NonExportable `
            -TextExtension @("2.5.29.19={critical}{text}ca=1&pathlength=0") `
            -NotBefore (Get-Date).AddMinutes(-5) `
            -NotAfter (Get-Date).AddYears($ValidityYears)

        Write-Log "Generated Root CA (Thumbprint: $($caCert.Thumbprint), Expires: $($caCert.NotAfter.ToString('yyyy-MM-dd')))."
    }

    # Isolate private key file to NT AUTHORITY\SYSTEM only
    $keyFilePath = Get-PrivateKeyFilePath -Certificate $caCert
    Protect-PrivateKeyFileSystemOnly -KeyFilePath $keyFilePath

    # Install ONLY the public certificate into LocalMachine\Root
    Install-PublicCertToRootStore -SourceCert $caCert

    # Verify LocalMachine\Root copy has NO private key attached
    $rootCheck = Get-ChildItem -Path "Cert:\LocalMachine\Root\$($caCert.Thumbprint)" -ErrorAction Stop
    if ($rootCheck.HasPrivateKey) {
        throw "Post-install verification failed: LocalMachine\Root entry must not have a private key."
    }

    # Persist thumbprint in HKLM:\SOFTWARE\Magen
    if (-not (Test-Path -LiteralPath $RegistryPath)) {
        New-Item -Path $RegistryPath -Force | Out-Null
    }
    Set-ItemProperty -Path $RegistryPath -Name "RootCaThumbprint" -Value $caCert.Thumbprint -Type String

    Write-Log "Magen Root CA provisioning complete (Thumbprint: $($caCert.Thumbprint))."
}

function Invoke-UninstallRootCA {
    Write-Log "Starting idempotent Magen Root CA removal..."

    $targetThumbprints = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    if (Test-Path -LiteralPath $RegistryPath) {
        $regVal = (Get-ItemProperty -Path $RegistryPath -Name "RootCaThumbprint" -ErrorAction SilentlyContinue).RootCaThumbprint
        if (-not [string]::IsNullOrWhiteSpace($regVal)) {
            [void]$targetThumbprints.Add($regVal)
        }
    }

    foreach ($storePath in @("Cert:\LocalMachine\Root", "Cert:\LocalMachine\My")) {
        $matches = Get-ChildItem -Path $storePath -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Subject -eq $SubjectName -or
                $_.FriendlyName -eq $FriendlyName -or
                $targetThumbprints.Contains($_.Thumbprint)
            }

        foreach ($cert in $matches) {
            [void]$targetThumbprints.Add($cert.Thumbprint)
            # If removing from LocalMachine\My, also clean up isolated CNG key file if present
            if ($storePath -eq "Cert:\LocalMachine\My" -and $cert.HasPrivateKey) {
                try {
                    $keyFile = Get-PrivateKeyFilePath -Certificate $cert
                    if ($keyFile -and (Test-Path -LiteralPath $keyFile)) {
                        # Reclaim ownership to Administrators if invoked outside LocalSystem (PS 5.1 safe 2>&1)
                        $prevEapUn = $ErrorActionPreference
                        $ErrorActionPreference = "Continue"
                        try {
                            & takeown.exe /F $keyFile /A 2>&1 | Out-Null
                            $toEc = $LASTEXITCODE
                            & icacls.exe $keyFile /grant "${SidAdministrators}:(F)" 2>&1 | Out-Null
                            $icEc = $LASTEXITCODE
                            if ($toEc -ne 0 -or $icEc -ne 0) {
                                Write-Log "ACL reclaim warnings (takeown=$toEc, icacls=$icEc) for $keyFile" "WARN"
                            }
                        } finally {
                            $ErrorActionPreference = $prevEapUn
                        }
                        Remove-Item -LiteralPath $keyFile -Force -ErrorAction SilentlyContinue
                        Write-Log "Deleted CNG private key file: $keyFile"
                    }
                } catch {
                    Write-Log "Could not resolve or delete key file for $($cert.Thumbprint): $($_.Exception.Message)" "WARN"
                }
            }

            Remove-Item -LiteralPath (Join-Path $storePath $cert.Thumbprint) -Force -ErrorAction SilentlyContinue
            Write-Log "Removed certificate $($cert.Thumbprint) from $storePath."
        }
    }

    if (Test-Path -LiteralPath $PublicCerPath) {
        Remove-Item -LiteralPath $PublicCerPath -Force -ErrorAction SilentlyContinue
        Write-Log "Removed exported public certificate: $PublicCerPath"
    }

    if (Test-Path -LiteralPath $RegistryPath) {
        Remove-ItemProperty -Path $RegistryPath -Name "RootCaThumbprint" -ErrorAction SilentlyContinue
    }

    Write-Log "Magen Root CA removal complete."
}

if ($Uninstall) {
    Invoke-UninstallRootCA
} else {
    Invoke-InstallRootCA
}
