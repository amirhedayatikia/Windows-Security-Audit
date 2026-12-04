# Test file for Get-PendingWindowsUpdate (F-18: reboot-pending)
# Pester is imported by the test runner (CI workflow)
# Under Pester v6 / PowerShell 5.1, scope isolation means helper functions and
# mock data must be defined inside each It block.

Describe "Get-PendingWindowsUpdate - F-18 Reboot Pending" {
    # Dot-source the function under test at Describe level
    $repoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $repoRoot 'functions\9.Get-PendingWindowsUpdate.ps1')

    It 'Returns AFFECTED with pending updates when IUpdateSearcher finds applicable updates' {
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
        function global:Test-Path {
            param($Path, $ErrorAction)
            $script:mockTestPath[$Path]
        }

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
        $script:mockTestPath = @{}

        $result = & {
            Get-PendingWindowsUpdate
        }

        $result.Status | Should -Be 'AFFECTED'
        $result.Items.Count | Should -Be 1
        $result.Items[0].KB | Should -Be 'KB5066835'
        $result.PendingReboot | Should -Be $false
    }

    It 'Returns NOT AFFECTED when no applicable updates are found' {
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
        function global:Test-Path {
            param($Path, $ErrorAction)
            $script:mockTestPath[$Path]
        }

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
        $script:mockTestPath = @{}

        $result = & {
            Get-PendingWindowsUpdate
        }

        $result.Status | Should -Be 'NOT AFFECTED'
        $result.Items.Count | Should -Be 0
    }

    It 'Returns ERROR when the Windows Update scan fails' {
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
        function global:Test-Path {
            param($Path, $ErrorAction)
            $script:mockTestPath[$Path]
        }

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

        $result = & {
            Get-PendingWindowsUpdate
        }

        $result.Status | Should -Be 'ERROR'
        $result.Error | Should -Not -BeNullOrEmpty
    }

    It 'Detects pending reboot via SystemInfo COM RebootRequired' {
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
        function global:Test-Path {
            param($Path, $ErrorAction)
            $script:mockTestPath[$Path]
        }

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
        $script:mockTestPath = @{}

        $result = & {
            Get-PendingWindowsUpdate
        }

        $result.PendingReboot | Should -Be $true
    }

    It 'Detects pending reboot via registry fallback when SystemInfo is unavailable' {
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
        function global:Test-Path {
            param($Path, $ErrorAction)
            $script:mockTestPath[$Path]
        }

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
        $script:mockTestPath = @{
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending' = $true
        }

        $result = & {
            Get-PendingWindowsUpdate
        }

        $result.PendingReboot | Should -Be $true
    }
}
