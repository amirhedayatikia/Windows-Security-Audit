# Test file for Get-WindowsBuildInfo (F-16: build info)
# Pester is imported by the test runner (CI workflow)
# Under Pester v6 / PowerShell 5.1, Mock works with dot-sourced functions
# (see Kev.Tests.ps1). function global: shadows do NOT work due to scope
# isolation. Use Mock for all cmdlet replacement.

Describe "Get-WindowsBuildInfo - F-16 Build Info" {
    # Dot-source the function under test and its dependency
    $repoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $repoRoot 'functions\1.Get-WindowsBuildInfo.ps1')
    . (Join-Path $repoRoot 'functions\11.Get-ReleaseChannelStatus.ps1')

    It 'Returns FullBuild and FullVersion from OS build number and UBR' {
        $os = [PSCustomObject]@{
            BuildNumber   = 26100
            Version       = '10.0.26100.33828'
            Caption       = 'Microsoft Windows 11 Home'
            InstallDate   = '20260101000000.000000+***'
            LastBootUpTime = '20260102000000.000000+***'
        }

        Mock Get-CimInstance {
            param($ClassName, $ErrorAction)
            if ($ClassName -eq 'Win32_OperatingSystem') { return $os }
            if ($ClassName -eq 'Win32_Processor') {
                return @([PSCustomObject]@{ Architecture = 9 })
            }
            return $null
        }
        Mock Get-ItemProperty {
            param($Path, $ErrorAction)
            if ($Path -like '*CurrentVersion*') {
                return [PSCustomObject]@{ UBR = 33828 }
            }
            return $null
        }
        Mock Get-ReleaseChannelStatus { return [PSCustomObject]@{ Channel = 'Release' } }

        $result = Get-WindowsBuildInfo
        $result.BuildNumber | Should -Be 26100
        $result.UBR | Should -Be 33828
        $result.FullBuild | Should -Be '10.0.26100.33828'
        $result.FullVersion | Should -Be '10.0.26100.33828'
        $result.OSCaption | Should -Be 'Microsoft Windows 11 Home'
        $result.Architecture | Should -Be 'x64'
        $result.Channel | Should -Be 'Release'
    }

    It 'Uses UBR null when UBR is missing (FullBuild omits UBR)' {
        $os = [PSCustomObject]@{
            BuildNumber   = 26100
            Version       = '10.0.26100.0'
            Caption       = 'Microsoft Windows 11 Pro'
            InstallDate   = '20260101000000.000000+***'
            LastBootUpTime = '20260102000000.000000+***'
        }

        Mock Get-CimInstance {
            param($ClassName, $ErrorAction)
            if ($ClassName -eq 'Win32_OperatingSystem') { return $os }
            if ($ClassName -eq 'Win32_Processor') {
                return @([PSCustomObject]@{ Architecture = 9 })
            }
            return $null
        }
        Mock Get-ItemProperty {
            param($Path, $ErrorAction)
            if ($Path -like '*CurrentVersion*') {
                return [PSCustomObject]@{ UBR = $null }
            }
            return $null
        }
        Mock Get-ReleaseChannelStatus { return [PSCustomObject]@{ Channel = 'Release' } }

        $result = Get-WindowsBuildInfo
        $result.FullBuild | Should -Be '10.0.26100'
        $result.FullVersion | Should -Be '10.0.26100'
        $result.UBR | Should -BeNull
    }

    It 'Detects release channel via Get-ReleaseChannelStatus' {
        $os = [PSCustomObject]@{
            BuildNumber   = 26100
            Version       = '10.0.26100.33828'
            Caption       = 'Microsoft Windows 11 Home'
            InstallDate   = '20260101000000.000000+***'
            LastBootUpTime = '20260102000000.000000+***'
        }

        Mock Get-CimInstance {
            param($ClassName, $ErrorAction)
            if ($ClassName -eq 'Win32_OperatingSystem') { return $os }
            if ($ClassName -eq 'Win32_Processor') {
                return @([PSCustomObject]@{ Architecture = 9 })
            }
            return $null
        }
        Mock Get-ItemProperty {
            param($Path, $ErrorAction)
            if ($Path -like '*CurrentVersion*') {
                return [PSCustomObject]@{ UBR = 33828 }
            }
            return $null
        }
        Mock Get-ReleaseChannelStatus { return [PSCustomObject]@{ Channel = 'Dev' } }

        $result = Get-WindowsBuildInfo
        $result.Channel | Should -Be 'Dev'
    }
}
