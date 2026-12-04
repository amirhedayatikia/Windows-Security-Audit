function Get-WindowsBuildInfo {
    <#
    .SYNOPSIS
        Gets Windows 11 build version and patch level information.

    .OUTPUTS
        PSCustomObject with BuildNumber, UBR, FullVersion, Channel, InstallDate, LastBoot, OSCaption, Version, Edition, Architecture
    #>
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $ubrRaw = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).UBR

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
            $procArch = Get-CimInstance Win32_Processor -ErrorAction Stop | Select-Object -First 1 Architecture
            $architecture = switch ($procArch.Architecture) {
                0 { "x86" }
                1 { "MIPS" }
                2 { "Alpha" }
                3 { "PowerPC" }
                6 { "IA64" }
                9 { "x64" }
                default { "Unknown ($($procArch.Architecture))" }
            }
        } catch {
            Write-Warning "Unable to retrieve processor architecture: $($_.Exception.Message)"
        }

        # Get release channel
        $channel = "Release"
        try {
            $channelInfo = Get-ReleaseChannelStatus -ErrorAction SilentlyContinue
            if ($channelInfo -and $channelInfo.Channel) {
                $channel = $channelInfo.Channel
            }
        } catch {
            Write-Warning "Unable to retrieve release channel: $($_.Exception.Message)"
        }

        $fullBuild = "10.0.$($os.BuildNumber).$ubr"

        [PSCustomObject]@{
            BuildNumber   = $os.BuildNumber
            UBR           = $ubr
            FullBuild     = $fullBuild
            FullVersion   = $fullBuild
            Channel       = $channel
            InstallDate   = $os.InstallDate
            LastBoot      = $os.LastBootUpTime
            OSCaption     = $os.Caption
            Version       = $os.Version
            Edition       = $edition
            Architecture  = $architecture
        }
    } catch {
        Write-Error "Failed to get Windows build info: $_"
        $null
    }
}