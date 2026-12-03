# Test file for Get-PendingWindowsUpdate (F-18: reboot-pending)
# Pester is imported by the test runner (CI workflow)

Describe "Get-PendingWindowsUpdate - F-18 Reboot Pending" {
    BeforeAll {
        # Dot-source the function under test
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
        $mockSearcher = [PSCustomObject]@{
            Search = $null
        }
        # Build a search result object with Updates collection and ResultCode
        $searchResult = [PSCustomObject]@{
            ResultCode = 2
            Updates    = @($mockUpdate)
        }
        $mockSearcher | Add-Member -MemberType ScriptMethod -Name Search -Value {
            param($criteria)
            return $searchResult
        } -Force

        $mockSession = [PSCustomObject]@{
            CreateUpdateSearcher = $null
        }
        $mockSession | Add-Member -MemberType ScriptMethod -Name CreateUpdateSearcher -Value {
            return $mockSearcher
        } -Force

        # Reboot NOT required
        $mockSysInfo = [PSCustomObject]@{ RebootRequired = $false }

        Mock New-Object {
            param($TypeName, $ErrorAction)
            if ($TypeName -eq 'Microsoft.Update.Session') { return $mockSession }
            if ($TypeName -eq 'Microsoft.Update.SystemInfo') { return $mockSysInfo }
            return $null
        }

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
        $mockSearcher = [PSCustomObject]@{
            Search = $null
        }
        $mockSearcher | Add-Member -MemberType ScriptMethod -Name Search -Value {
            param($criteria)
            return $searchResult
        } -Force

        $mockSession = [PSCustomObject]@{
            CreateUpdateSearcher = $null
        }
        $mockSession | Add-Member -MemberType ScriptMethod -Name CreateUpdateSearcher -Value {
            return $mockSearcher
        } -Force

        $mockSysInfo = [PSCustomObject]@{ RebootRequired = $false }

        Mock New-Object {
            param($TypeName, $ErrorAction)
            if ($TypeName -eq 'Microsoft.Update.Session') { return $mockSession }
            if ($TypeName -eq 'Microsoft.Update.SystemInfo') { return $mockSysInfo }
            return $null
        }

        $result = Get-PendingWindowsUpdate
        $result.Status | Should -Be 'NOT AFFECTED'
        $result.Items.Count | Should -Be 0
    }

    It 'Returns ERROR when the Windows Update scan fails' {
        $mockSearcher = [PSCustomObject]@{
            Search = $null
        }
        $mockSearcher | Add-Member -MemberType ScriptMethod -Name Search -Value {
            param($criteria)
            throw 'Search failed'
        } -Force

        $mockSession = [PSCustomObject]@{
            CreateUpdateSearcher = $null
        }
        $mockSession | Add-Member -MemberType ScriptMethod -Name CreateUpdateSearcher -Value {
            return $mockSearcher
        } -Force

        Mock New-Object {
            param($TypeName, $ErrorAction)
            if ($TypeName -eq 'Microsoft.Update.Session') { return $mockSession }
            return $null
        }

        $result = Get-PendingWindowsUpdate
        $result.Status | Should -Be 'ERROR'
        $result.Error | Should -Not -BeNullOrEmpty
    }

    It 'Detects pending reboot via SystemInfo COM RebootRequired' {
        $searchResult = [PSCustomObject]@{
            ResultCode = 2
            Updates    = @()
        }
        $mockSearcher = [PSCustomObject]@{
            Search = $null
        }
        $mockSearcher | Add-Member -MemberType ScriptMethod -Name Search -Value {
            param($criteria)
            return $searchResult
        } -Force

        $mockSession = [PSCustomObject]@{
            CreateUpdateSearcher = $null
        }
        $mockSession | Add-Member -MemberType ScriptMethod -Name CreateUpdateSearcher -Value {
            return $mockSearcher
        } -Force

        $mockSysInfo = [PSCustomObject]@{ RebootRequired = $true }

        Mock New-Object {
            param($TypeName, $ErrorAction)
            if ($TypeName -eq 'Microsoft.Update.Session') { return $mockSession }
            if ($TypeName -eq 'Microsoft.Update.SystemInfo') { return $mockSysInfo }
            return $null
        }

        $result = Get-PendingWindowsUpdate
        $result.PendingReboot | Should -Be $true
        $result.Evidence | Should -Match 'Pending reboot: True'
    }

    It 'Detects pending reboot via registry fallback when SystemInfo is unavailable' {
        $searchResult = [PSCustomObject]@{
            ResultCode = 2
            Updates    = @()
        }
        $mockSearcher = [PSCustomObject]@{
            Search = $null
        }
        $mockSearcher | Add-Member -MemberType ScriptMethod -Name Search -Value {
            param($criteria)
            return $searchResult
        } -Force

        $mockSession = [PSCustomObject]@{
            CreateUpdateSearcher = $null
        }
        $mockSession | Add-Member -MemberType ScriptMethod -Name CreateUpdateSearcher -Value {
            return $mockSearcher
        } -Force

        # SystemInfo COM throws -> falls back to registry
        Mock New-Object {
            param($TypeName, $ErrorAction)
            if ($TypeName -eq 'Microsoft.Update.Session') { return $mockSession }
            if ($TypeName -eq 'Microsoft.Update.SystemInfo') { throw 'COM not available' }
            return $null
        }
        Mock Test-Path {
            param($Path, $ErrorAction)
            if ($Path -like '*RebootPending') { return $true }
            return $false
        }

        $result = Get-PendingWindowsUpdate
        $result.PendingReboot | Should -Be $true
    }
}
