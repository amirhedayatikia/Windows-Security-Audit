# Test file for Get-PendingWindowsUpdate (F-18: reboot-pending)
# Pester is imported by the test runner (CI workflow)
# Under Pester v6 / PowerShell 5.1, Mock works with dot-sourced functions
# when dot-sourced at BeforeAll level (see Kev.Tests.ps1 pattern).
# Get-PendingWindowsUpdate delegates to wrapper functions so tests can Mock
# those instead of New-Object -ComObject / Test-Path.

Describe "Get-PendingWindowsUpdate - F-18 Reboot Pending" {
    BeforeAll {
        # Dot-source the function under test (includes wrapper functions)
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\9.Get-PendingWindowsUpdate.ps1')
    }

    It 'Returns AFFECTED with pending updates when IUpdateSearcher finds applicable updates' {
        $mockUpdate = [PSCustomObject]@{
            Title                 = 'Cumulative Update for Windows 11'
            KBArticleIDs          = @('KB5066835')
            Categories            = @([PSCustomObject]@{ Name = 'Critical Updates' })
            MsrcSeverity          = 'Critical'
            MaxDownloadSize       = 104857600
            IsHidden              = $false
            IsMandatory           = $true
            IsUninstallable       = $true
            Identity              = [PSCustomObject]@{ UpdateID = 'GUID-1' }
            LastDeploymentChangeTime = '2026-01-01'
        }
        $searchResult = [PSCustomObject]@{
            ResultCode = 2
            Updates    = @($mockUpdate)
        }
        $mockSearcher = [PSCustomObject]@{}
        $mockSearcher | Add-Member -MemberType ScriptMethod -Name Search -Value {
            param($criteria)
            return $searchResult
        } -Force
        $mockSession = [PSCustomObject]@{}
        $mockSession | Add-Member -MemberType ScriptMethod -Name CreateUpdateSearcher -Value {
            return $mockSearcher
        } -Force
        $mockSystemInfo = [PSCustomObject]@{ RebootRequired = $false }

        Mock Get-WindowsUpdateSession { return $mockSession }
        Mock Get-WindowsUpdateSystemInfo { return $mockSystemInfo }

        $result = Get-PendingWindowsUpdate
        $result.Status | Should -Be 'AFFECTED'
        $result.Items.Count | Should -Be 1
        $result.Items[0].KB | Should -Be 'KB5066835'
        $result.PendingReboot | Should -Be $false
    }

    It 'Returns NOT AFFECTED when no applicable updates are found' {
        $searchResult = [PSCustomObject]@{
            ResultCode = 2
            Updates    = @()
        }
        $mockSearcher = [PSCustomObject]@{}
        $mockSearcher | Add-Member -MemberType ScriptMethod -Name Search -Value {
            param($criteria)
            return $searchResult
        } -Force
        $mockSession = [PSCustomObject]@{}
        $mockSession | Add-Member -MemberType ScriptMethod -Name CreateUpdateSearcher -Value {
            return $mockSearcher
        } -Force
        $mockSystemInfo = [PSCustomObject]@{ RebootRequired = $false }

        Mock Get-WindowsUpdateSession { return $mockSession }
        Mock Get-WindowsUpdateSystemInfo { return $mockSystemInfo }

        $result = Get-PendingWindowsUpdate
        $result.Status | Should -Be 'NOT AFFECTED'
        $result.Items.Count | Should -Be 0
    }

    It 'Returns ERROR when the Windows Update scan fails' {
        $mockSearcher = [PSCustomObject]@{}
        $mockSearcher | Add-Member -MemberType ScriptMethod -Name Search -Value {
            param($criteria)
            throw 'Search failed'
        } -Force
        $mockSession = [PSCustomObject]@{}
        $mockSession | Add-Member -MemberType ScriptMethod -Name CreateUpdateSearcher -Value {
            return $mockSearcher
        } -Force

        Mock Get-WindowsUpdateSession { return $mockSession }

        $result = Get-PendingWindowsUpdate
        $result.Status | Should -Be 'ERROR'
        $result.Error | Should -Not -BeNullOrEmpty
    }

    It 'Detects pending reboot via SystemInfo COM RebootRequired' {
        $searchResult = [PSCustomObject]@{
            ResultCode = 2
            Updates    = @()
        }
        $mockSearcher = [PSCustomObject]@{}
        $mockSearcher | Add-Member -MemberType ScriptMethod -Name Search -Value {
            param($criteria)
            return $searchResult
        } -Force
        $mockSession = [PSCustomObject]@{}
        $mockSession | Add-Member -MemberType ScriptMethod -Name CreateUpdateSearcher -Value {
            return $mockSearcher
        } -Force
        $mockSystemInfo = [PSCustomObject]@{ RebootRequired = $true }

        Mock Get-WindowsUpdateSession { return $mockSession }
        Mock Get-WindowsUpdateSystemInfo { return $mockSystemInfo }

        $result = Get-PendingWindowsUpdate
        $result.PendingReboot | Should -Be $true
    }

    It 'Detects pending reboot via registry fallback when SystemInfo is unavailable' {
        $searchResult = [PSCustomObject]@{
            ResultCode = 2
            Updates    = @()
        }
        $mockSearcher = [PSCustomObject]@{}
        $mockSearcher | Add-Member -MemberType ScriptMethod -Name Search -Value {
            param($criteria)
            return $searchResult
        } -Force
        $mockSession = [PSCustomObject]@{}
        $mockSession | Add-Member -MemberType ScriptMethod -Name CreateUpdateSearcher -Value {
            return $mockSearcher
        } -Force

        Mock Get-WindowsUpdateSession { return $mockSession }
        Mock Get-WindowsUpdateSystemInfo { return $null }
        Mock Test-RebootPendingRegistryPath {
            param($Path)
            if ($Path -like '*RebootPending') { return $true }
            return $false
        }

        $result = Get-PendingWindowsUpdate
        $result.PendingReboot | Should -Be $true
        $result.Status | Should -Be 'AFFECTED'
    }

    It 'Returns REQUIRES ELEVATION on access denied error (F-18)' {
        Mock Get-WindowsUpdateSession { throw 'Access denied creating COM session' }

        $result = Get-PendingWindowsUpdate
        $result.Status | Should -Be 'REQUIRES ELEVATION'
        $result.Error | Should -Not -BeNullOrEmpty
    }
}
