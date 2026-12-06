function Test-SecurityFeatureIsAdmin {
    <#
    .SYNOPSIS
        Checks whether the current process is running with administrator privileges (wrapper for mocking).
    #>
    [CmdletBinding()]
    param()

    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
}

function Get-SecurityFeatureBitLockerVolume {
    <#
    .SYNOPSIS
        Gets BitLocker volume status for a mount point (wrapper for mocking).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$MountPoint
    )

    Get-BitLockerVolume -MountPoint $MountPoint -ErrorAction Stop
}

function Get-SecurityFeatureOS {
    <#
    .SYNOPSIS
        Gets Win32_OperatingSystem via CIM (wrapper for mocking).
    #>
    [CmdletBinding()]
    param()

    Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
}

function Get-SecurityFeatureEncryptableVolume {
    <#
    .SYNOPSIS
        Gets Win32_EncryptableVolume instances via CIM (wrapper for mocking).
    #>
    [CmdletBinding()]
    param()

    Get-CimInstance -Namespace "root\CIMV2\Security\MicrosoftVolumeEncryption" -ClassName Win32_EncryptableVolume -ErrorAction Stop
}

function Get-SecurityFeatureEncryptableVolumeStatus {
    <#
    .SYNOPSIS
        Invokes GetProtectionStatus on a Win32_EncryptableVolume CIM instance (wrapper for mocking).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][object]$Volume
    )

    Invoke-CimMethod -InputObject $Volume -MethodName GetProtectionStatus -ErrorAction Stop
}

function Confirm-SecurityFeatureSecureBoot {
    <#
    .SYNOPSIS
        Queries UEFI Secure Boot state (wrapper for mocking).
    #>
    [CmdletBinding()]
    param()

    Confirm-SecureBootUEFI -ErrorAction Stop
}

function Get-SecurityFeatureTpm {
    <#
    .SYNOPSIS
        Queries TPM state via Get-Tpm (wrapper for mocking).
    #>
    [CmdletBinding()]
    param()

    Get-Tpm -ErrorAction Stop
}

function Get-SecurityFeatureCimTpm {
    <#
    .SYNOPSIS
        Queries Win32_Tpm in root\cimv2\Security\MicrosoftTpm (wrapper for mocking).
    #>
    [CmdletBinding()]
    param()

    Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftTpm' -ClassName Win32_Tpm -ErrorAction SilentlyContinue | Select-Object -First 1
}

function Get-SecurityFeatureMpComputerStatus {
    <#
    .SYNOPSIS
        Queries Windows Defender status via Get-MpComputerStatus (wrapper for mocking).
    #>
    [CmdletBinding()]
    param()

    Get-MpComputerStatus -ErrorAction Stop
}

function Get-SecurityFeatureAntiVirusProduct {
    <#
    .SYNOPSIS
        Queries registered antivirus products from root\SecurityCenter2 (wrapper for mocking).
    #>
    [CmdletBinding()]
    param()

    Get-CimInstance -Namespace "root\SecurityCenter2" -ClassName AntiVirusProduct -ErrorAction SilentlyContinue
}

function Get-SecurityFeatureFirewallProfile {
    <#
    .SYNOPSIS
        Queries effective Windows Firewall profiles (wrapper for mocking).
    #>
    [CmdletBinding()]
    param()

    try {
        return @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    } catch {
        Write-Verbose "PolicyStore ActiveStore not supported, using default store"
        return @(Get-NetFirewallProfile -ErrorAction Stop)
    }
}

function Get-SecurityFeatureConnectionProfile {
    <#
    .SYNOPSIS
        Queries active network connection profiles (wrapper for mocking).
    #>
    [CmdletBinding()]
    param()

    @(Get-NetConnectionProfile -ErrorAction SilentlyContinue)
}

function Get-ElevationAssessment {
    <#
    .SYNOPSIS
        Returns the Administrator Privileges assessment (SEC-ELEV-001).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][bool]$IsAdmin
    )

    if (-not $IsAdmin) {
        return (New-AssessmentResult `
            -CheckId "SEC-ELEV-001" `
            -Name "Administrator Privileges" `
            -Status "REQUIRES ELEVATION" `
            -Severity "Informational" `
            -Summary "Audit is not running with administrator privileges" `
            -Reason "BitLocker, TPM, and Secure Boot assessments require elevated rights. Run PowerShell as Administrator for complete results." `
            -Evidence @("Current user is not in Administrators group") `
            -Source "WindowsPrincipal.IsInRole" `
            -Confidence "High")
    }

    return (New-AssessmentResult `
        -CheckId "SEC-ELEV-001" `
        -Name "Administrator Privileges" `
        -Status "PASS" `
        -Severity "Informational" `
        -Summary "Audit is running with administrator privileges" `
        -Reason "Elevated context detected; all security checks can query full system state" `
        -Evidence @("Current user is in Administrators group") `
        -Source "WindowsPrincipal.IsInRole" `
        -Confidence "High")
}

function Get-BitLockerAssessment {
    <#
    .SYNOPSIS
        Assesses BitLocker encryption on the system volume (SEC-BL-001).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][bool]$IsAdmin
    )

    # On Windows Home, disk encryption is assessed via Device Encryption (SEC-DE-001) to avoid double-failing (R8-04)
    $os = Get-SecurityFeatureOS
    if ($os -and $os.Caption -like "*Home*") {
        return (New-AssessmentResult `
            -CheckId "SEC-BL-001" `
            -Name "BitLocker System Volume" `
            -Status "NOT APPLICABLE" `
            -Severity "Informational" `
            -Summary "BitLocker management is not applicable on Windows Home edition" `
            -Reason "BitLocker management requires Pro/Enterprise/Education; Windows Home disk encryption is assessed via Device Encryption (SEC-DE-001)" `
            -Evidence @("OSCaption: $($os.Caption)") `
            -Source "Win32_OperatingSystem" `
            -Confidence "High")
    }

    if (-not $IsAdmin) {
        return (New-AssessmentResult `
            -CheckId "SEC-BL-001" `
            -Name "BitLocker System Volume" `
            -Status "REQUIRES ELEVATION" `
            -Severity "Informational" `
            -Summary "BitLocker assessment requires administrator privileges" `
            -Reason "Get-BitLockerVolume requires elevated rights to query encryption status" `
            -Evidence @("Audit not running as Administrator") `
            -Source "Get-BitLockerVolume (skipped)" `
            -Confidence "High")
    }

    try {
        $bl = Get-SecurityFeatureBitLockerVolume -MountPoint $env:SystemDrive
        $blItem = [PSCustomObject]@{
            Volume           = $env:SystemDrive
            ProtectionStatus = $bl.ProtectionStatus
            VolumeStatus     = $bl.VolumeStatus
            EncryptionMethod = $bl.EncryptionMethod
            KeyProtector     = $bl.KeyProtector
        }

        if ($bl.ProtectionStatus -eq "On" -and $bl.VolumeStatus -eq "FullyEncrypted") {
            return (New-AssessmentResult `
                -CheckId "SEC-BL-001" `
                -Name "BitLocker System Volume" `
                -Status "PASS" `
                -Severity "Informational" `
                -Summary "System volume is encrypted and protected" `
                -Reason "BitLocker ProtectionStatus is On and VolumeStatus is FullyEncrypted" `
                -Evidence @("ProtectionStatus: On", "VolumeStatus: FullyEncrypted", "EncryptionMethod: $($bl.EncryptionMethod)", "VolumeType: $($bl.VolumeType)") `
                -Source "Get-BitLockerVolume" `
                -Confidence "High" `
                -Items @($blItem))
        } elseif ($bl.ProtectionStatus -eq "On" -and $bl.VolumeStatus -eq "EncryptionInProgress") {
            return (New-AssessmentResult `
                -CheckId "SEC-BL-001" `
                -Name "BitLocker System Volume" `
                -Status "FAIL" `
                -Severity "High" `
                -Summary "BitLocker encryption in progress" `
                -Reason "EncryptionInProgress; volume is not yet fully encrypted" `
                -Evidence @("ProtectionStatus: On", "VolumeStatus: EncryptionInProgress", "EncryptionMethod: $($bl.EncryptionMethod)") `
                -Source "Get-BitLockerVolume" `
                -Confidence "High" `
                -Items @($blItem))
        } elseif ($bl.ProtectionStatus -eq "On" -and $bl.VolumeStatus -eq "FullyDecrypted") {
            return (New-AssessmentResult `
                -CheckId "SEC-BL-001" `
                -Name "BitLocker System Volume" `
                -Status "FAIL" `
                -Severity "High" `
                -Summary "System volume is decrypted (not encrypted)" `
                -Reason "VolumeStatus is FullyDecrypted; system volume is not encrypted" `
                -Evidence @("ProtectionStatus: On", "VolumeStatus: FullyDecrypted") `
                -Source "Get-BitLockerVolume" `
                -Confidence "High" `
                -Items @($blItem))
        } elseif ($bl.ProtectionStatus -eq "Off") {
            return (New-AssessmentResult `
                -CheckId "SEC-BL-001" `
                -Name "BitLocker System Volume" `
                -Status "FAIL" `
                -Severity "High" `
                -Summary "BitLocker is off (not protecting the volume)" `
                -Reason "BitLocker ProtectionStatus is Off" `
                -Evidence @("ProtectionStatus: Off", "VolumeStatus: $($bl.VolumeStatus)") `
                -Source "Get-BitLockerVolume" `
                -Confidence "High" `
                -Items @($blItem))
        } else {
            return (New-AssessmentResult `
                -CheckId "SEC-BL-001" `
                -Name "BitLocker System Volume" `
                -Status "UNKNOWN" `
                -Severity "Medium" `
                -Summary "BitLocker status indeterminate" `
                -Reason "ProtectionStatus=$($bl.ProtectionStatus), VolumeStatus=$($bl.VolumeStatus)" `
                -Evidence @("ProtectionStatus: $($bl.ProtectionStatus)", "VolumeStatus: $($bl.VolumeStatus)") `
                -Source "Get-BitLockerVolume" `
                -Confidence "Low" `
                -Items @($blItem))
        }
    } catch {
        $ex = $_.Exception
        $errMsg = $ex.Message
        $isAccessDenied = ($ex -is [System.UnauthorizedAccessException]) -or
            ($errMsg -match "access denied|privilege|unauthorized|elevated") -or
            ($ex -is [System.Management.Automation.CmdletInvocationException] -and
             $ex.TargetObject -is [System.Management.Automation.ErrorRecord] -and
             $ex.TargetObject.Exception -is [System.UnauthorizedAccessException])

        if ($isAccessDenied) {
            return (New-AssessmentResult `
                -CheckId "SEC-BL-001" `
                -Name "BitLocker System Volume" `
                -Status "REQUIRES ELEVATION" `
                -Severity "Informational" `
                -Summary "BitLocker assessment requires administrator privileges" `
                -Reason "Get-BitLockerVolume access denied: $errMsg" `
                -Evidence @("Current user is not in Administrators group") `
                -Source "Get-BitLockerVolume" `
                -Confidence "High")
        }

        return (New-AssessmentResult `
            -CheckId "SEC-BL-001" `
            -Name "BitLocker System Volume" `
            -Status "ERROR" `
            -Severity "Medium" `
            -Summary "Unable to query BitLocker status" `
            -Reason "Get-BitLockerVolume failed: $errMsg" `
            -Evidence @($errMsg) `
            -Source "Get-BitLockerVolume" `
            -Confidence "N/A" `
            -SourceError $errMsg)
    }
}

function Get-DeviceEncryptionAssessment {
    <#
    .SYNOPSIS
        Assesses Windows Home Device Encryption status (SEC-DE-001).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][bool]$IsAdmin
    )

    $os = Get-SecurityFeatureOS
    $isHome = $os -and $os.Caption -like "*Home*"
    if ($isHome -and -not $IsAdmin) {
        return (New-AssessmentResult `
            -CheckId "SEC-DE-001" `
            -Name "Device Encryption" `
            -Status "REQUIRES ELEVATION" `
            -Severity "Informational" `
            -Summary "Device Encryption assessment requires administrator privileges" `
            -Reason "Win32_EncryptableVolume requires elevated rights to query Device Encryption state" `
            -Evidence @("Audit not running as Administrator") `
            -Source "Win32_EncryptableVolume (skipped)" `
            -Confidence "High")
    } elseif ($isHome) {
        try {
            $devEnc = Get-SecurityFeatureEncryptableVolume
            $encVolumes = @($devEnc)
            $anyProtected = $false
            $anyStatusRead = $false
            $volItems = @()

            foreach ($vol in $encVolumes) {
                $protectionStatus = $null
                try {
                    $psResult = Get-SecurityFeatureEncryptableVolumeStatus -Volume $vol
                    if ($null -ne $psResult -and $null -ne $psResult.ProtectionStatus) {
                        $protectionStatus = $psResult.ProtectionStatus
                        $anyStatusRead = $true
                    }
                } catch {
                    Write-Verbose "Failed to get protection status for volume: $($_.Exception.Message)"
                }
                if ($protectionStatus -eq 1) { $anyProtected = $true }
                $volItems += [PSCustomObject]@{
                    Volume           = $vol.DeviceID
                    ProtectionStatus = if ($null -ne $protectionStatus) { $protectionStatus } else { 'Unknown' }
                }
            }

            if ($anyProtected) {
                return (New-AssessmentResult `
                    -CheckId "SEC-DE-001" `
                    -Name "Device Encryption" `
                    -Status "PASS" `
                    -Severity "Informational" `
                    -Summary "Device Encryption is active on at least one volume" `
                    -Reason "Win32_EncryptableVolume reports ProtectionStatus=1 (protected) for at least one volume" `
                    -Evidence @("Device Encryption active on Windows Home edition") `
                    -Source "Win32_EncryptableVolume (root\CIMV2\Security\MicrosoftVolumeEncryption)" `
                    -Confidence "High" `
                    -Items $volItems)
            } elseif (-not $anyStatusRead -and $encVolumes.Count -gt 0) {
                return (New-AssessmentResult `
                    -CheckId "SEC-DE-001" `
                    -Name "Device Encryption" `
                    -Status "UNKNOWN" `
                    -Severity "Medium" `
                    -Summary "Unable to read Device Encryption protection status" `
                    -Reason "Win32_EncryptableVolume returned volumes but GetProtectionStatus did not return a status" `
                    -Evidence @("Volumes found: $($encVolumes.Count)", "GetProtectionStatus unavailable") `
                    -Source "Win32_EncryptableVolume (root\CIMV2\Security\MicrosoftVolumeEncryption)" `
                    -Confidence "Low" `
                    -Items $volItems)
            } else {
                return (New-AssessmentResult `
                    -CheckId "SEC-DE-001" `
                    -Name "Device Encryption" `
                    -Status "FAIL" `
                    -Severity "High" `
                    -Summary "Device Encryption is not enabled on any volume" `
                    -Reason "Win32_EncryptableVolume reports no protected volumes on Windows Home edition" `
                    -Evidence @("Device Encryption not active on any volume") `
                    -Source "Win32_EncryptableVolume (root\CIMV2\Security\MicrosoftVolumeEncryption)" `
                    -Confidence "High" `
                    -Items $volItems)
            }
        } catch {
            $errMsg = $_.Exception.Message
            if ($_.Exception -is [System.UnauthorizedAccessException] -or $errMsg -match "access denied|privilege|unauthorized|elevated") {
                return (New-AssessmentResult `
                    -CheckId "SEC-DE-001" `
                    -Name "Device Encryption" `
                    -Status "REQUIRES ELEVATION" `
                    -Severity "Informational" `
                    -Summary "Device Encryption assessment requires administrator privileges" `
                    -Reason "Win32_EncryptableVolume access denied: $errMsg" `
                    -Evidence @($errMsg) `
                    -Source "Win32_EncryptableVolume" `
                    -Confidence "High")
            }

            return (New-AssessmentResult `
                -CheckId "SEC-DE-001" `
                -Name "Device Encryption" `
                -Status "ERROR" `
                -Severity "Medium" `
                -Summary "Unable to query Device Encryption status" `
                -Reason "Win32_EncryptableVolume query failed: $errMsg" `
                -Evidence @($errMsg) `
                -Source "Win32_EncryptableVolume" `
                -Confidence "N/A" `
                -SourceError $errMsg)
        }
    }

    return (New-AssessmentResult `
        -CheckId "SEC-DE-001" `
        -Name "Device Encryption" `
        -Status "NOT APPLICABLE" `
        -Severity "Informational" `
        -Summary "Device Encryption check not applicable on non-Home edition" `
        -Reason "Device Encryption is a Windows Home edition feature; BitLocker is used on Pro/Enterprise/Education" `
        -Evidence @("OSCaption: $($os.Caption)") `
        -Source "Win32_OperatingSystem" `
        -Confidence "High")
}

function Get-SecureBootAssessment {
    <#
    .SYNOPSIS
        Assesses UEFI Secure Boot state (SEC-SB-001).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][bool]$IsAdmin
    )

    if (-not $IsAdmin) {
        return (New-AssessmentResult `
            -CheckId "SEC-SB-001" `
            -Name "Secure Boot" `
            -Status "REQUIRES ELEVATION" `
            -Severity "Informational" `
            -Summary "Secure Boot assessment requires administrator privileges" `
            -Reason "Confirm-SecureBootUEFI requires elevated rights to query UEFI Secure Boot state" `
            -Evidence @("Audit not running as Administrator") `
            -Source "Confirm-SecureBootUEFI (skipped)" `
            -Confidence "High")
    }

    try {
        $sb = Confirm-SecurityFeatureSecureBoot
        if ($sb) {
            return (New-AssessmentResult `
                -CheckId "SEC-SB-001" `
                -Name "Secure Boot" `
                -Status "PASS" `
                -Severity "Informational" `
                -Summary "UEFI Secure Boot is enabled" `
                -Reason "Confirm-SecureBootUEFI returned True" `
                -Evidence @("SecureBoot: True") `
                -Source "Confirm-SecureBootUEFI" `
                -Confidence "High" `
                -Items @([PSCustomObject]@{ SecureBoot = $true }))
        }

        return (New-AssessmentResult `
            -CheckId "SEC-SB-001" `
            -Name "Secure Boot" `
            -Status "FAIL" `
            -Severity "High" `
            -Summary "UEFI Secure Boot is disabled" `
            -Reason "Confirm-SecureBootUEFI returned False" `
            -Evidence @("SecureBoot: False") `
            -Source "Confirm-SecureBootUEFI" `
            -Confidence "High" `
            -Items @([PSCustomObject]@{ SecureBoot = $false }))
    } catch {
        $ex = $_.Exception
        $errMsg = $ex.Message
        $inner = if ($ex -is [System.Management.Automation.CmdletInvocationException] -and $ex.TargetObject -is [System.Management.Automation.ErrorRecord]) {
            $ex.TargetObject.Exception
        } else {
            $ex.InnerException
        }

        if (($ex -is [System.UnauthorizedAccessException]) -or ($inner -is [System.UnauthorizedAccessException])) {
            return (New-AssessmentResult `
                -CheckId "SEC-SB-001" `
                -Name "Secure Boot" `
                -Status "REQUIRES ELEVATION" `
                -Severity "Informational" `
                -Summary "Secure Boot assessment requires administrator privileges" `
                -Reason "Confirm-SecureBootUEFI access denied: $errMsg" `
                -Evidence @($errMsg) `
                -Source "Confirm-SecureBootUEFI" `
                -Confidence "High")
        } elseif (($ex -is [System.PlatformNotSupportedException]) -or ($inner -is [System.PlatformNotSupportedException])) {
            return (New-AssessmentResult `
                -CheckId "SEC-SB-001" `
                -Name "Secure Boot" `
                -Status "NOT APPLICABLE" `
                -Severity "Informational" `
                -Summary "UEFI Secure Boot is not supported on this platform/firmware" `
                -Reason "Confirm-SecureBootUEFI threw PlatformNotSupportedException (legacy BIOS or unsupported firmware)" `
                -Evidence @($errMsg) `
                -Source "Confirm-SecureBootUEFI" `
                -Confidence "High")
        }

        return (New-AssessmentResult `
            -CheckId "SEC-SB-001" `
            -Name "Secure Boot" `
            -Status "ERROR" `
            -Severity "Medium" `
            -Summary "Unable to query Secure Boot status" `
            -Reason "Confirm-SecureBootUEFI failed: $errMsg" `
            -Evidence @($errMsg) `
            -Source "Confirm-SecureBootUEFI" `
            -Confidence "N/A" `
            -SourceError $errMsg)
    }
}

function Get-TpmAssessment {
    <#
    .SYNOPSIS
        Assesses TPM 2.0 readiness and spec version (SEC-TPM-001).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][bool]$IsAdmin
    )

    if (-not $IsAdmin) {
        return (New-AssessmentResult `
            -CheckId "SEC-TPM-001" `
            -Name "TPM 2.0" `
            -Status "REQUIRES ELEVATION" `
            -Severity "Informational" `
            -Summary "TPM assessment requires administrator privileges" `
            -Reason "Get-Tpm requires elevated rights to query TPM hardware state" `
            -Evidence @("Audit not running as Administrator") `
            -Source "Get-Tpm (skipped)" `
            -Confidence "High")
    }

    try {
        $tpm = Get-SecurityFeatureTpm
        $specVersion = 'Unknown'
        $tpmSpecSource = 'Unknown'
        try {
            $cimTpm = Get-SecurityFeatureCimTpm
            if ($cimTpm -and $null -ne $cimTpm.SpecVersion -and -not [string]::IsNullOrWhiteSpace([string]$cimTpm.SpecVersion)) {
                $specVersion = ([string]$cimTpm.SpecVersion).Split(',')[0].Trim()
                $tpmSpecSource = 'Win32_Tpm.SpecVersion (root\cimv2\Security\MicrosoftTpm)'
            }
        } catch {
            $specVersion = 'Unknown'
        }

        $isSpec2 = $specVersion -like '2.*'
        $isSpecUnknown = ($specVersion -eq 'Unknown')
        $items = @([PSCustomObject]@{
            TpmPresent      = $tpm.TpmPresent
            TpmReady        = $tpm.TpmReady
            TpmEnabled      = $tpm.TpmEnabled
            TpmActivated    = $tpm.TpmActivated
            TpmOwned        = $tpm.TpmOwned
            SpecVersion     = $specVersion
            TpmSpecSource   = $tpmSpecSource
            ManufacturerId  = $tpm.ManufacturerIdTxt
            ManufacturerVer = $tpm.ManufacturerVersion
        })
        $tpmEvidence = @(
            "Present: $($tpm.TpmPresent)",
            "Ready: $($tpm.TpmReady)",
            "Enabled: $($tpm.TpmEnabled)",
            "Activated: $($tpm.TpmActivated)",
            "SpecVersion: $specVersion"
        )

        if ($tpm.TpmPresent -and $tpm.TpmReady -and $tpm.TpmEnabled -and $tpm.TpmActivated -and $isSpec2) {
            return (New-AssessmentResult `
                -CheckId "SEC-TPM-001" `
                -Name "TPM 2.0" `
                -Status "PASS" `
                -Severity "Informational" `
                -Summary "TPM 2.0 is present, ready, enabled, and activated" `
                -Reason "All TPM readiness flags are true and spec version is 2.x" `
                -Evidence $tpmEvidence `
                -Source "Get-Tpm + Win32_Tpm (root\cimv2\Security\MicrosoftTpm)" `
                -Confidence "High" `
                -Items $items)
        } elseif ($tpm.TpmPresent -and $tpm.TpmReady -and $tpm.TpmEnabled -and $tpm.TpmActivated -and $isSpecUnknown) {
            return (New-AssessmentResult `
                -CheckId "SEC-TPM-001" `
                -Name "TPM 2.0" `
                -Status "UNKNOWN" `
                -Severity "Medium" `
                -Summary "TPM is active but spec version could not be determined" `
                -Reason "Win32_Tpm SpecVersion was unavailable; cannot verify TPM 2.0 compliance" `
                -Evidence $tpmEvidence `
                -Source "Get-Tpm + Win32_Tpm (root\cimv2\Security\MicrosoftTpm)" `
                -Confidence "Low" `
                -Items $items)
        } elseif ($tpm.TpmPresent -and $tpm.TpmReady -and -not $isSpec2 -and -not $isSpecUnknown) {
            return (New-AssessmentResult `
                -CheckId "SEC-TPM-001" `
                -Name "TPM 2.0" `
                -Status "FAIL" `
                -Severity "High" `
                -Summary "TPM present but spec version is not 2.x (Windows 11 requires TPM 2.0)" `
                -Reason "TPM spec version is $specVersion; Windows 11 requires 2.x" `
                -Evidence $tpmEvidence `
                -Source "Get-Tpm + Win32_Tpm (root\cimv2\Security\MicrosoftTpm)" `
                -Confidence "High" `
                -Items $items)
        } elseif ($tpm.TpmPresent -and $tpm.TpmReady) {
            return (New-AssessmentResult `
                -CheckId "SEC-TPM-001" `
                -Name "TPM 2.0" `
                -Status "FAIL" `
                -Severity "Medium" `
                -Summary "TPM present but not fully enabled/activated" `
                -Reason "TPM is present and ready but Enabled=$($tpm.TpmEnabled) or Activated=$($tpm.TpmActivated)" `
                -Evidence $tpmEvidence `
                -Source "Get-Tpm + Win32_Tpm (root\cimv2\Security\MicrosoftTpm)" `
                -Confidence "High" `
                -Items $items)
        }

        return (New-AssessmentResult `
            -CheckId "SEC-TPM-001" `
            -Name "TPM 2.0" `
            -Status "FAIL" `
            -Severity "High" `
            -Summary "TPM not present or not ready" `
            -Reason "Present=$($tpm.TpmPresent), Ready=$($tpm.TpmReady), SpecVersion=$specVersion" `
            -Evidence $tpmEvidence `
            -Source "Get-Tpm + Win32_Tpm (root\cimv2\Security\MicrosoftTpm)" `
            -Confidence "High" `
            -Items $items)
    } catch {
        $errMsg = $_.Exception.Message
        return (New-AssessmentResult `
            -CheckId "SEC-TPM-001" `
            -Name "TPM 2.0" `
            -Status "ERROR" `
            -Severity "Medium" `
            -Summary "Unable to query TPM status" `
            -Reason "Get-Tpm failed: $errMsg" `
            -Evidence @($errMsg) `
            -Source "Get-Tpm" `
            -Confidence "N/A" `
            -SourceError $errMsg)
    }
}

function Get-DefenderAssessment {
    <#
    .SYNOPSIS
        Assesses Windows Defender and registered third-party antivirus state (SEC-WD-001).
    #>
    [CmdletBinding()]
    param()

    $defender = $null
    $defenderErr = $null
    try {
        $defender = Get-SecurityFeatureMpComputerStatus
    } catch {
        $defenderErr = $_.Exception.Message
    }

    # Query SecurityCenter2 regardless of whether Get-MpComputerStatus succeeded
    # (third-party AV often disables the Defender service).
    # Decode productState bitmask:
    #   0x1000 bit = real-time scanner enabled
    #   0x0010 bit = definitions out of date (0 = up-to-date, 0x10 = out-of-date)
    $thirdPartyProducts = @()
    try {
        $avProducts = Get-SecurityFeatureAntiVirusProduct
        foreach ($av in @($avProducts)) {
            $avName = if ($av.displayName) { [string]$av.displayName } elseif ($av.productName) { [string]$av.productName } else { $null }
            if ($avName -and $avName -notmatch 'Windows Defender|Microsoft Defender') {
                $stateVal = $null
                $isEnabled = $null
                $isUpToDate = $null
                if ($null -ne $av.productState) {
                    try {
                        $stateVal = [int]$av.productState
                        $isEnabled = (($stateVal -band 0x1000) -ne 0)
                        $isUpToDate = (($stateVal -band 0x0010) -eq 0)
                    } catch {
                        $stateVal = $null
                    }
                }
                $thirdPartyProducts += [PSCustomObject]@{
                    Name         = $avName
                    ProductState = if ($null -ne $stateVal) { ('0x{0:X6}' -f $stateVal) } else { 'Unknown' }
                    Enabled      = $isEnabled
                    UpToDate     = $isUpToDate
                }
            }
        }
    } catch {
        Write-Verbose "Could not query SecurityCenter2 for AV products: $($_.Exception.Message)"
    }

    $activeUpToDateThirdParty = @($thirdPartyProducts | Where-Object { $_.Enabled -eq $true -and $_.UpToDate -eq $true })
    $activeOutdatedThirdParty = @($thirdPartyProducts | Where-Object { $_.Enabled -eq $true -and $_.UpToDate -eq $false })
    $unknownStateThirdParty   = @($thirdPartyProducts | Where-Object { $null -eq $_.Enabled -or $null -eq $_.UpToDate })

    if ($defender) {
        $sigStale = $false
        $sigAgeDays = $null
        if ($null -ne $defender.AntivirusSignatureAge -and $defender.AntivirusSignatureAge -is [ValueType]) {
            $sigAgeDays = [int]$defender.AntivirusSignatureAge
            if ($sigAgeDays -gt 7) { $sigStale = $true }
        } elseif ($defender.AntivirusSignatureLastUpdated) {
            try {
                $ageSpan = (Get-Date) - [datetime]$defender.AntivirusSignatureLastUpdated
                $sigAgeDays = [int][math]::Floor($ageSpan.TotalDays)
                if ($sigAgeDays -gt 7) { $sigStale = $true }
            } catch {
                $sigAgeDays = $null
            }
        }

        $items = @([PSCustomObject]@{
            AntivirusEnabled                = $defender.AntivirusEnabled
            RealTimeProtectionEnabled       = $defender.RealTimeProtectionEnabled
            AntispywareEnabled              = $defender.AntispywareEnabled
            BehaviorMonitorEnabled          = $defender.BehaviorMonitorEnabled
            IoavProtectionEnabled           = $defender.IoavProtectionEnabled
            OnAccessProtectionEnabled       = $defender.OnAccessProtectionEnabled
            LastQuickScanTime               = if ($defender.QuickScanEndTime) { $defender.QuickScanEndTime } else { 'N/A' }
            LastFullScanTime                = if ($defender.FullScanEndTime) { $defender.FullScanEndTime } else { 'N/A' }
            AntivirusSignatureVersion       = $defender.AntivirusSignatureVersion
            AntivirusSignatureLastUpdated   = $defender.AntivirusSignatureLastUpdated
            AntivirusSignatureAgeDays       = $sigAgeDays
            AntispywareSignatureVersion     = $defender.AntispywareSignatureVersion
            AntispywareSignatureLastUpdated = $defender.AntispywareSignatureLastUpdated
            ThirdPartyAntivirusDetected     = ($thirdPartyProducts.Count -gt 0)
            ThirdPartyProducts              = $thirdPartyProducts
        })

        if ($activeUpToDateThirdParty.Count -gt 0) {
            $names = ($activeUpToDateThirdParty | ForEach-Object { "$($_.Name) ($($_.ProductState))" }) -join ', '
            return (New-AssessmentResult `
                -CheckId "SEC-WD-001" `
                -Name "Windows Defender" `
                -Status "PASS" `
                -Severity "Informational" `
                -Summary "Active and up-to-date third-party antivirus detected: $names" `
                -Reason "SecurityCenter2 reports an enabled, up-to-date third-party antivirus product; Defender passive/off state is expected" `
                -Evidence @("ThirdPartyAV: $names", "DefenderAntivirusEnabled: $($defender.AntivirusEnabled)", "DefenderRTP: $($defender.RealTimeProtectionEnabled)") `
                -Source "Get-MpComputerStatus + SecurityCenter2" `
                -Confidence "High" `
                -Items $items)
        } elseif ($defender.AntivirusEnabled -and $defender.RealTimeProtectionEnabled -and -not $sigStale) {
            return (New-AssessmentResult `
                -CheckId "SEC-WD-001" `
                -Name "Windows Defender" `
                -Status "PASS" `
                -Severity "Informational" `
                -Summary "Windows Defender Antivirus is enabled with real-time protection and current signatures" `
                -Reason "AntivirusEnabled=True, RealTimeProtectionEnabled=True, and signature age is within 7 days" `
                -Evidence @("AntivirusEnabled: $($defender.AntivirusEnabled)", "RealTimeProtection: $($defender.RealTimeProtectionEnabled)", "SignatureVersion: $($defender.AntivirusSignatureVersion)", "SignatureUpdated: $($defender.AntivirusSignatureLastUpdated)", "SignatureAgeDays: $sigAgeDays") `
                -Source "Get-MpComputerStatus" `
                -Confidence "High" `
                -Items $items)
        } elseif ($defender.AntivirusEnabled -and $defender.RealTimeProtectionEnabled -and $sigStale) {
            return (New-AssessmentResult `
                -CheckId "SEC-WD-001" `
                -Name "Windows Defender" `
                -Status "FAIL" `
                -Severity "Medium" `
                -Summary "Windows Defender signatures are stale ($sigAgeDays days old)" `
                -Reason "AntivirusEnabled=True and RealTimeProtectionEnabled=True, but signature definitions are older than 7 days ($sigAgeDays days)" `
                -Evidence @("AntivirusEnabled: $($defender.AntivirusEnabled)", "RealTimeProtection: $($defender.RealTimeProtectionEnabled)", "SignatureAgeDays: $sigAgeDays", "SignatureUpdated: $($defender.AntivirusSignatureLastUpdated)") `
                -Source "Get-MpComputerStatus" `
                -Confidence "High" `
                -Items $items)
        } elseif ($activeOutdatedThirdParty.Count -gt 0) {
            $names = ($activeOutdatedThirdParty | ForEach-Object { "$($_.Name) ($($_.ProductState))" }) -join ', '
            return (New-AssessmentResult `
                -CheckId "SEC-WD-001" `
                -Name "Windows Defender" `
                -Status "FAIL" `
                -Severity "Medium" `
                -Summary "Third-party antivirus detected but definitions are out of date: $names" `
                -Reason "SecurityCenter2 productState indicates third-party antivirus definitions are outdated" `
                -Evidence @("ThirdPartyAV: $names", "DefenderAntivirusEnabled: $($defender.AntivirusEnabled)") `
                -Source "Get-MpComputerStatus + SecurityCenter2" `
                -Confidence "High" `
                -Items $items)
        } elseif ($unknownStateThirdParty.Count -gt 0 -and -not $defender.AntivirusEnabled) {
            $names = ($unknownStateThirdParty | ForEach-Object { $_.Name }) -join ', '
            return (New-AssessmentResult `
                -CheckId "SEC-WD-001" `
                -Name "Windows Defender" `
                -Status "UNKNOWN" `
                -Severity "Medium" `
                -Summary "Third-party antivirus detected ($names) but protection state could not be verified" `
                -Reason "SecurityCenter2 did not provide a decodable productState for third-party antivirus; cannot confirm active protection" `
                -Evidence @("ThirdPartyAV: $names", "ProductState: Unknown", "DefenderAntivirusEnabled: $($defender.AntivirusEnabled)") `
                -Source "Get-MpComputerStatus + SecurityCenter2" `
                -Confidence "Low" `
                -Items $items)
        } elseif ($defender.AntivirusEnabled) {
            return (New-AssessmentResult `
                -CheckId "SEC-WD-001" `
                -Name "Windows Defender" `
                -Status "FAIL" `
                -Severity "Medium" `
                -Summary "Windows Defender enabled but real-time protection is off" `
                -Reason "AntivirusEnabled=True but RealTimeProtectionEnabled=$($defender.RealTimeProtectionEnabled)" `
                -Evidence @("AntivirusEnabled: $($defender.AntivirusEnabled)", "RealTimeProtection: $($defender.RealTimeProtectionEnabled)") `
                -Source "Get-MpComputerStatus" `
                -Confidence "High" `
                -Items $items)
        }

        return (New-AssessmentResult `
            -CheckId "SEC-WD-001" `
            -Name "Windows Defender" `
            -Status "FAIL" `
            -Severity "High" `
            -Summary "Windows Defender Antivirus is disabled and no active up-to-date third-party AV detected" `
            -Reason "AntivirusEnabled=False and no active third-party AV verified via SecurityCenter2" `
            -Evidence @("AntivirusEnabled: $($defender.AntivirusEnabled)", "ThirdPartyProductsChecked: $($thirdPartyProducts.Count)") `
            -Source "Get-MpComputerStatus + SecurityCenter2" `
            -Confidence "High" `
            -Items $items)
    } elseif ($activeUpToDateThirdParty.Count -gt 0) {
        $names = ($activeUpToDateThirdParty | ForEach-Object { "$($_.Name) ($($_.ProductState))" }) -join ', '
        return (New-AssessmentResult `
            -CheckId "SEC-WD-001" `
            -Name "Windows Defender" `
            -Status "PASS" `
            -Severity "Informational" `
            -Summary "Active and up-to-date third-party antivirus detected: $names" `
            -Reason "Defender query unavailable ($defenderErr), but SecurityCenter2 verifies an enabled, up-to-date third-party antivirus" `
            -Evidence @("ThirdPartyAV: $names", "DefenderQueryNote: $defenderErr") `
            -Source "SecurityCenter2" `
            -Confidence "High" `
            -Items $thirdPartyProducts)
    } elseif ($activeOutdatedThirdParty.Count -gt 0) {
        $names = ($activeOutdatedThirdParty | ForEach-Object { "$($_.Name) ($($_.ProductState))" }) -join ', '
        return (New-AssessmentResult `
            -CheckId "SEC-WD-001" `
            -Name "Windows Defender" `
            -Status "FAIL" `
            -Severity "Medium" `
            -Summary "Third-party antivirus detected but definitions are out of date: $names" `
            -Reason "SecurityCenter2 productState indicates third-party antivirus definitions are outdated" `
            -Evidence @("ThirdPartyAV: $names", "DefenderQueryNote: $defenderErr") `
            -Source "SecurityCenter2" `
            -Confidence "High" `
            -Items $thirdPartyProducts)
    }

    return (New-AssessmentResult `
        -CheckId "SEC-WD-001" `
        -Name "Windows Defender" `
        -Status "ERROR" `
        -Severity "Medium" `
        -Summary "Unable to query Windows Defender status" `
        -Reason "Get-MpComputerStatus failed: $defenderErr" `
        -Evidence @($defenderErr) `
        -Source "Get-MpComputerStatus" `
        -Confidence "N/A" `
        -SourceError $defenderErr)
}

function Get-FirewallAssessment {
    <#
    .SYNOPSIS
        Assesses Windows Firewall active network profile enforcement (SEC-FW-001).
    #>
    [CmdletBinding()]
    param()

    try {
        $fwProfiles = @(Get-SecurityFeatureFirewallProfile)
        if ($fwProfiles.Count -eq 0) {
            throw "Get-NetFirewallProfile returned no firewall profiles"
        }

        $netProfiles = @()
        try {
            $netProfiles = @(Get-SecurityFeatureConnectionProfile)
        } catch {
            Write-Verbose "Failed to get network connection profiles: $($_.Exception.Message)"
        }

        $profileDetails = @()
        foreach ($p in $fwProfiles) {
            $profileDetails += [PSCustomObject]@{
                Name                  = $p.Name
                Enabled               = $p.Enabled
                DefaultInboundAction  = $p.DefaultInboundAction
                DefaultOutboundAction = $p.DefaultOutboundAction
                NotifyOnListen        = $p.NotifyOnListen
                PolicyStoreSource     = if ($p.PolicyStoreSource) { $p.PolicyStoreSource } else { 'Unknown' }
            }
        }

        $activeCategories = @()
        foreach ($np in $netProfiles) {
            $cat = if ($np.NetworkCategory) { [string]$np.NetworkCategory } else { 'Unknown' }
            if ($activeCategories -notcontains $cat) {
                $activeCategories += $cat
            }
        }

        $categoryToProfile = @{
            'DomainAuthenticated' = 'Domain'
            'Domain'              = 'Domain'
            'Private'             = 'Private'
            'Public'              = 'Public'
        }

        $activeProfileStates = @()
        $allActiveEnabled = $true
        $anyActiveFound = $false
        foreach ($cat in $activeCategories) {
            $profileName = if ($categoryToProfile.ContainsKey($cat)) { $categoryToProfile[$cat] } else { $cat }
            $fwProfile = $fwProfiles | Where-Object { $_.Name -eq $profileName } | Select-Object -First 1
            if ($fwProfile) {
                $anyActiveFound = $true
                $isEnabled = [bool]$fwProfile.Enabled
                $activeProfileStates += "${profileName}: Enabled=$isEnabled"
                if (-not $isEnabled) {
                    $allActiveEnabled = $false
                }
            }
        }

        $fwEvidence = @($profileDetails | ForEach-Object {
            "$($_.Name): Enabled=$($_.Enabled), Inbound=$($_.DefaultInboundAction), Outbound=$($_.DefaultOutboundAction)"
        })

        if ($anyActiveFound -and $allActiveEnabled) {
            return (New-AssessmentResult `
                -CheckId "SEC-FW-001" `
                -Name "Windows Firewall" `
                -Status "PASS" `
                -Severity "Informational" `
                -Summary "Windows Firewall is enabled on all active network profile(s): $($activeProfileStates -join '; ')" `
                -Reason "ActiveStore firewall policy is enabled for active network categories: $($activeCategories -join ', ')" `
                -Evidence $fwEvidence `
                -Source "Get-NetFirewallProfile -PolicyStore ActiveStore + Get-NetConnectionProfile" `
                -Confidence "High" `
                -Items $profileDetails)
        } elseif ($anyActiveFound -and -not $allActiveEnabled) {
            return (New-AssessmentResult `
                -CheckId "SEC-FW-001" `
                -Name "Windows Firewall" `
                -Status "FAIL" `
                -Severity "High" `
                -Summary "Windows Firewall is disabled on active network profile(s)" `
                -Reason "ActiveStore firewall policy is disabled for one or more active network categories: $($activeCategories -join ', ')" `
                -Evidence $fwEvidence `
                -Source "Get-NetFirewallProfile -PolicyStore ActiveStore + Get-NetConnectionProfile" `
                -Confidence "High" `
                -Items $profileDetails)
        }

        # No active network connections found: require ALL profiles enabled for PASS (F-11)
        $disabledProfiles = @($fwProfiles | Where-Object { -not [bool]$_.Enabled })
        if ($disabledProfiles.Count -eq 0) {
            $enabledNames = @($fwProfiles | ForEach-Object { $_.Name }) -join ', '
            return (New-AssessmentResult `
                -CheckId "SEC-FW-001" `
                -Name "Windows Firewall" `
                -Status "PASS" `
                -Severity "Informational" `
                -Summary "Windows Firewall is enabled on all $($fwProfiles.Count) profile(s): $enabledNames (no active network connection detected)" `
                -Reason "No active network connection detected; all ActiveStore firewall profiles are enabled" `
                -Evidence $fwEvidence `
                -Source "Get-NetFirewallProfile -PolicyStore ActiveStore" `
                -Confidence "High" `
                -Items $profileDetails)
        }

        $disabledNames = @($disabledProfiles | ForEach-Object { $_.Name }) -join ', '
        return (New-AssessmentResult `
            -CheckId "SEC-FW-001" `
            -Name "Windows Firewall" `
            -Status "FAIL" `
            -Severity "High" `
            -Summary "Windows Firewall is disabled on profile(s): $disabledNames (no active network connection detected)" `
            -Reason "No active network connection detected; one or more ActiveStore firewall profiles are disabled ($disabledNames)" `
            -Evidence $fwEvidence `
            -Source "Get-NetFirewallProfile -PolicyStore ActiveStore" `
            -Confidence "High" `
            -Items $profileDetails)
    } catch {
        $errMsg = $_.Exception.Message
        return (New-AssessmentResult `
            -CheckId "SEC-FW-001" `
            -Name "Windows Firewall" `
            -Status "ERROR" `
            -Severity "Medium" `
            -Summary "Unable to query Windows Firewall status" `
            -Reason "Get-NetFirewallProfile failed: $errMsg" `
            -Evidence @($errMsg) `
            -Source "Get-NetFirewallProfile -PolicyStore ActiveStore" `
            -Confidence "N/A" `
            -SourceError $errMsg)
    }
}

function Test-SecurityFeature {
    <#
    .SYNOPSIS
        Checks Windows security feature status with evidence-based verdicts.

    .DESCRIPTION
        Assesses Administrator Privileges, BitLocker, Device Encryption (Home),
        Secure Boot, TPM 2.0, Windows Defender, and Windows Firewall via focused
        per-feature assessment helpers.
        Returns standardized assessment objects created via New-AssessmentResult.

    .OUTPUTS
        Array of PSCustomObject with CheckId, Name, Status, Severity, Summary, Reason,
        Evidence, Source, Timestamp, Confidence, Items, Error
    #>
    [CmdletBinding()]
    param()

    $isAdmin = [bool](Test-SecurityFeatureIsAdmin)
    $results = [System.Collections.Generic.List[object]]::new()

    $results.Add((Get-ElevationAssessment -IsAdmin $isAdmin))
    $results.Add((Get-BitLockerAssessment -IsAdmin $isAdmin))
    $results.Add((Get-DeviceEncryptionAssessment -IsAdmin $isAdmin))
    $results.Add((Get-SecureBootAssessment -IsAdmin $isAdmin))
    $results.Add((Get-TpmAssessment -IsAdmin $isAdmin))
    $results.Add((Get-DefenderAssessment))
    $results.Add((Get-FirewallAssessment))

    return $results.ToArray()
}
