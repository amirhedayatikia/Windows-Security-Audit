# Test file for Get-WindowsBuildInfo (F-16: build info)
# Pester is imported by the test runner (CI workflow)
# Under Pester v6 / PowerShell 5.1, Mock works with dot-sourced functions
# when dot-sourced at BeforeAll level (see Kev.Tests.ps1 pattern).
# Get-WindowsBuildInfo delegates to wrapper functions so tests can Mock
# those instead of built-in cmdlets.

Describe "Get-WindowsBuildInfo - F-16 Build Info" {
    BeforeAll {
        # Dot-source the function under test (includes wrapper functions)
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\1.Get-WindowsBuildInfo.ps1')
        . (Join-Path $repoRoot 'functions\11.Get-ReleaseChannelStatus.ps1')
    }

    It 'Returns FullBuild and FullVersion from OS build number and UBR' {
        $os = [PSCustomObject]@{
            BuildNumber   = 26100
            Version       = '10.0.26100.33828'
            Caption       = 'Microsoft Windows 11 Home'
            InstallDate   = '20260101000000.000000+***'
            LastBootUpTime = '20260102000000.000000+***'
        }

        Mock Get-LocalSoftwareBuildInfoOS { return $os }
        Mock Get-LocalSoftwareBuildInfoProcessor { return @([PSCustomObject]@{ Architecture = 9 }) }
        Mock Get-LocalSoftwareBuildInfoUBR { return 33828 }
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

        Mock Get-LocalSoftwareBuildInfoOS { return $os }
        Mock Get-LocalSoftwareBuildInfoProcessor { return @([PSCustomObject]@{ Architecture = 9 }) }
        Mock Get-LocalSoftwareBuildInfoUBR { return $null }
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

        Mock Get-LocalSoftwareBuildInfoOS { return $os }
        Mock Get-LocalSoftwareBuildInfoProcessor { return @([PSCustomObject]@{ Architecture = 9 }) }
        Mock Get-LocalSoftwareBuildInfoUBR { return 33828 }
        Mock Get-ReleaseChannelStatus { return [PSCustomObject]@{ Channel = 'Dev' } }

        $result = Get-WindowsBuildInfo
        $result.Channel | Should -Be 'Dev'
    }

    It 'Maps ARM64 processor architecture (12) to ARM64 (F-16)' {
        $os = [PSCustomObject]@{
            BuildNumber    = 26100
            Version        = '10.0.26100.33828'
            Caption        = 'Microsoft Windows 11 Pro'
            InstallDate    = '20260101000000.000000+***'
            LastBootUpTime = '20260102000000.000000+***'
        }

        Mock Get-LocalSoftwareBuildInfoOS { return $os }
        Mock Get-LocalSoftwareBuildInfoProcessor { return @([PSCustomObject]@{ Architecture = 12 }) }
        Mock Get-LocalSoftwareBuildInfoUBR { return 33828 }
        Mock Get-ReleaseChannelStatus { return $null }

        $result = Get-WindowsBuildInfo
        $result.Architecture | Should -Be 'ARM64'
        $result.Channel | Should -Be 'Unknown'
    }
}
