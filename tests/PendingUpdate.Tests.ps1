# Test file for Get-PendingWindowsUpdate (F-18: reboot-pending)
# Pester is imported by the test runner (CI workflow)

Describe "Get-PendingWindowsUpdate - F-18 Reboot Pending" {
    BeforeAll {
        # Dot-source the function under test
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\9.Get-PendingWindowsUpdate.ps1')
    }

    # Shadow New-Object globally so it is visible inside dot-sourced functions.
    # The production code calls New-Object -ComObject "..." so we accept -ComObject.
    function global:New-Object {
        param(
            $ComObject,
            $TypeName,
            $ErrorAction
        )
        $typeName = if ($ComObject) { $ComObject } else { $TypeName }
        if ($typeName -eq 'Microsoft.Update.Session') {
            $script:mockSession
        }
        elseif ($typeName -eq 'Microsoft.Update.SystemInfo') {
            $script:mockSystemInfo
        }
        else {
            $null
        }
    }

    # Shadow Test-Path globally for registry fallback tests.
    function global:Test-Path {
        param($Path, $ErrorAction)
        $script:mockTestPath[$Path]
    }

    BeforeEach {
        $script:mockSession = $null
        $script:mockSystemInfo = $null
        $script:mockTestPath = @{}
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
        $script:mockSession = $mockSession
        $script:mockSystemInfo = [PSCustomObject]@{ RebootRequired = $false }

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
        $script:mockSession = $mockSession
        $script:mockSystemInfo = [PSCustomObject]@{ RebootRequired = $false }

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
        $script:mockSession = $mockSession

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
        $script:mockSession = $mockSession
        $script:mockSystemInfo = [PSCustomObject]@{ RebootRequired = $true }

        $result = Get-PendingWindowsUpdate
        $result.PendingReboot | Should -Be $true
        $result.Evidence | Should -Match 'Pending reboot: True'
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
        $script:mockSession = $mockSession
        $script:mockSystemInfo = $null
        $script:mockTestPath['HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'] = $true

        $result = Get-PendingWindowsUpdate
        $result.PendingReboot | Should -Be $true
    }
}
