function Get-LocalSoftwareBuildInfoOS {
    <#
    .SYNOPSIS
        Gets Win32_OperatingSystem (wrapper for mocking in tests).
    .DESCRIPTION
        Queries Win32_OperatingSystem via CIM. Separated from
        Get-WindowsBuildInfo so tests can mock this wrapper instead of
        the built-in Get-CimInstance cmdlet (which Pester cannot mock
        under PowerShell 5.1).
    .OUTPUTS
        Win32_OperatingSystem object.
    #>
    [CmdletBinding()]
    param()

    Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
}

function Get-LocalSoftwareBuildInfoProcessor {
    <#
    .SYNOPSIS
        Gets Win32_Processor (wrapper for mocking in tests).
    .DESCRIPTION
        Queries Win32_Processor via CIM. Separated from
        Get-WindowsBuildInfo so tests can mock this wrapper instead of
        the built-in Get-CimInstance cmdlet.
    .OUTPUTS
        Win32_Processor object(s).
    #>
    [CmdletBinding()]
    param()

    Get-CimInstance Win32_Processor -ErrorAction Stop | Select-Object -First 1
}

function Get-LocalSoftwareBuildInfoUBR {
    <#
    .SYNOPSIS
        Gets Windows UBR from registry (wrapper for mocking in tests).
    .DESCRIPTION
        Reads the UBR value from HKLM:\...\CurrentVersion. Separated from
        Get-WindowsBuildInfo so tests can mock this wrapper instead of
        the built-in Get-ItemProperty cmdlet.
    .OUTPUTS
        The UBR value (integer or $null).
    #>
    [CmdletBinding()]
    param()

    (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).UBR
}

function Get-LocalSoftwareBuildInfoDisplayVersion {
    <#
    .SYNOPSIS
        Gets Windows DisplayVersion (e.g., 24H2) from registry (wrapper for mocking in tests).
    .OUTPUTS
        The DisplayVersion string or $null.
    #>
    [CmdletBinding()]
    param()

    $props = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    if ($props.DisplayVersion) { return $props.DisplayVersion }
    if ($props.ReleaseId) { return $props.ReleaseId }
    return $null
}

function Get-WindowsBuildInfo {
    <#
    .SYNOPSIS
        Gets Windows 11 build version and patch level information.

    .OUTPUTS
        PSCustomObject with BuildNumber, UBR, FullVersion, Channel, InstallDate, LastBoot, OSCaption, Version, Edition, Architecture
    #>
    [CmdletBinding()]
    param()

    try {
        $os = Get-LocalSoftwareBuildInfoOS
        $ubrRaw = Get-LocalSoftwareBuildInfoUBR

        # Validate UBR - must be a valid integer. Missing UBR is $null (not 0) so that
        # callers can distinguish "UBR retrieved" from "UBR unavailable" and mark the
        # audit incomplete instead of fabricating a build like 10.0.26100.0.
        $ubr = $null
        if ($null -ne $ubrRaw -and $ubrRaw -ne '') {
            $ubr = [int]$ubrRaw
        }

        # Build FullBuild: include UBR only when present (avoid "10.0.26100.").
        if ($null -ne $ubr) {
            $fullBuild = "10.0.$($os.BuildNumber).$ubr"
        } else {
            $fullBuild = "10.0.$($os.BuildNumber)"
        }

        # Get edition from OS Caption (more reliable than OSProductSuite bitmask)
        $edition = $null
        try {
            $edition = $os.Caption
        } catch {
            Write-Warning "Unable to retrieve Windows edition: $($_.Exception.Message)"
        }

        # Get architecture
        $architecture = $null
        try {
            $procArch = Get-LocalSoftwareBuildInfoProcessor
            $architecture = switch ($procArch.Architecture) {
                0 { "x86" }
                1 { "MIPS" }
                2 { "Alpha" }
                3 { "PowerPC" }
                5 { "ARM" }
                6 { "IA64" }
                9 { "x64" }
                12 { "ARM64" }
                default { "Unknown ($($procArch.Architecture))" }
            }
        } catch {
            Write-Warning "Unable to retrieve processor architecture: $($_.Exception.Message)"
        }

        # Get release channel (never fabricate "Release" when unavailable)
        $channel = "Unknown"
        try {
            $channelInfo = Get-ReleaseChannelStatus -ErrorAction SilentlyContinue
            if ($channelInfo -and $channelInfo.Channel) {
                $channel = $channelInfo.Channel
            }
        } catch {
            Write-Warning "Unable to retrieve release channel: $($_.Exception.Message)"
        }

        # Get DisplayVersion (e.g., 24H2)
        $displayVersion = $null
        try {
            $displayVersion = Get-LocalSoftwareBuildInfoDisplayVersion
        } catch {
            Write-Verbose "Unable to retrieve DisplayVersion: $($_.Exception.Message)"
        }

        [PSCustomObject]@{
            BuildNumber    = $os.BuildNumber
            UBR            = $ubr
            FullBuild      = $fullBuild
            FullVersion    = $fullBuild
            DisplayVersion = $displayVersion
            Channel        = $channel
            InstallDate    = $os.InstallDate
            LastBoot       = $os.LastBootUpTime
            OSCaption      = $os.Caption
            Version        = $os.Version
            Edition        = $edition
            Architecture   = $architecture
        }
    } catch {
        Write-Error "Failed to get Windows build info: $_"
        $null
    }
}
