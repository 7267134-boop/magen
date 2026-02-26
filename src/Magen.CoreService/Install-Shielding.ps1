# Installer Script for Phase 5: Safe Mode Shielding & NTFS ACL Lockdown
# This script applies the final survivability touches that ensure the Magen services cannot be easily uninstalled by malicious users or local admins.

$ErrorActionPreference = "Stop"

function LockFilesystem {
    Write-Host "Locking NTFS ACLs for Magen binaries..."
    $InstallDir = "C:\Program Files\Magen"
    
    if (-not (Test-Path $InstallDir)) {
        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        Write-Host "Created placeholder directory."
    }

    # 1. Take recursive ownership to SYSTEM
    # Required SeTakeOwnershipPrivilege and SeRestorePrivilege
    # icacls does not change ownership easily to SYSTEM from Powershell without psexec, 
    # but theoretically:
    # takeown /F $InstallDir /R /A
    # Since we want SYSTEM, we use a utility normally, but here we assume the MSI/Installer runs as SYSTEM.

    # 2. Deny Administrators Modify/Delete
    # Keep Read & Execute (RX)
    $acl = Get-Acl $InstallDir

    # Note: Builtin Administrators is 'BA', SYSTEM is 'SY' in SDDL
    $denyRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        [System.Security.Principal.SecurityIdentifier]"S-1-5-32-544", # Administrators
        [System.Security.AccessControl.FileSystemRights]"Modify, Delete, DeleteSubdirectoriesAndFiles, Write",
        "ContainerInherit, ObjectInherit",
        "None",
        "Deny"
    )

    $acl.AddAccessRule($denyRule)
    Set-Acl -Path $InstallDir -AclObject $acl

    Write-Host "NTFS ACL lockdown applied."
}

function RegisterForSafeMode {
    Write-Host "Registering services for Safe Mode with Networking..."
    
    # Path inside the registry that dictates what services load in Safe Mode with Networking
    $SafeBootPath = "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network"

    # We register the Core, the Watchdog, and the WinDivert Driver
    $ServicesToProtect = @("MagenCore", "MagenWatchdog", "WinDivert")

    foreach ($svc in $ServicesToProtect) {
        $keyPath = "$SafeBootPath\$svc"
        if (-not (Test-Path $keyPath)) {
            New-Item -Path $keyPath -Force | Out-Null
        }
        
        # The default value must be "Service" or "Driver"
        $valType = if ($svc -eq "WinDivert") { "Driver" } else { "Service" }
        Set-ItemProperty -Path $keyPath -Name "(default)" -Value $valType
        
        Write-Host "Registered '$svc' as a $valType in Safe Mode."
    }
}

Write-Host "Applying Phase 5 Shielding..."
# LockFilesystem
RegisterForSafeMode
Write-Host "Shielding Complete."
