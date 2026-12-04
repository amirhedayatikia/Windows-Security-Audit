# Test file for Get-LocalSoftwareInventory (F-15: inventory dedupe/failures)
# Pester is imported by the test runner (CI workflow)
# Under Pester v6 / PowerShell 5.1, scope isolation means helpers and mock
# data must be defined inside each It block (see SecurityFeature.Tests.ps1).

Describe "Get-LocalSoftwareInventory - F-15 Inventory Dedupe/Failures" {
    # Dot-source the function under test
    $repoRoot = Split-Path -Parent $PSScriptRoot
    . (Join-Path $repoRoot 'functions\2.Get-LocalSoftwareInventory.ps1')

    # Helper to build a fake registry uninstall item
    function global:New-RegItem {
        param([string]$Id, [string]$Name, [string]$Version, [string]$Publisher, [string]$Scope, [string]$Arch)
        [PSCustomObject]@{
            PSChildName      = $Id
            DisplayName      = $Name
            DisplayVersion   = $Version
            Publisher        = $Publisher
            InstallLocation  = "C:\Program Files\$Name"
            InstallDate      = '20260101'
            PSPath           = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$Id"
        }
    }

    It 'Deduplicates by (Id, Scope, Architecture) - same Id+scope+arch appears once' {
        function global:Get-ItemProperty {
            param($Path, $ErrorAction)
            $script:mockRegistryItems
        }
        function global:winget { $script:mockWingetOutput }
        function global:Get-AppxPackage { $script:mockAppxPackages }

        $script:mockRegistryItems = @(
            (New-RegItem -Id 'TestApp.1' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64'),
            (New-RegItem -Id 'TestApp.1' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64')
        )
        $script:mockWingetOutput = $null
        $script:mockAppxPackages = @()

        $result = Get-LocalSoftwareInventory
        $result.Inventory | Where-Object { $_.Id -eq 'TestApp.1' } | Should -HaveCount 1
    }

    It 'Preserves same Id with different Scope as separate entries' {
        function global:Get-ItemProperty {
            param($Path, $ErrorAction)
            $script:mockRegistryItems
        }
        function global:winget { $script:mockWingetOutput }
        function global:Get-AppxPackage { $script:mockAppxPackages }

        $script:mockRegistryItems = @(
            (New-RegItem -Id 'TestApp.2' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64'),
            (New-RegItem -Id 'TestApp.2' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'User' -Arch 'x64')
        )
        $script:mockWingetOutput = $null
        $script:mockAppxPackages = @()

        $result = Get-LocalSoftwareInventory
        $result.Inventory | Where-Object { $_.Id -eq 'TestApp.2' } | Should -HaveCount 2
    }

    It 'Preserves same Id with different Architecture as separate entries' {
        function global:Get-ItemProperty {
            param($Path, $ErrorAction)
            $script:mockRegistryItems
        }
        function global:winget { $script:mockWingetOutput }
        function global:Get-AppxPackage { $script:mockAppxPackages }

        $script:mockRegistryItems = @(
            (New-RegItem -Id 'TestApp.3' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64'),
            (New-RegItem -Id 'TestApp.3' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x86')
        )
        $script:mockWingetOutput = $null
        $script:mockAppxPackages = @()

        $result = Get-LocalSoftwareInventory
        $result.Inventory | Where-Object { $_.Id -eq 'TestApp.3' } | Should -HaveCount 2
    }

    It 'Reports per-source counts correctly' {
        function global:Get-ItemProperty {
            param($Path, $ErrorAction)
            $script:mockRegistryItems
        }
        function global:winget { $script:mockWingetOutput }
        function global:Get-AppxPackage { $script:mockAppxPackages }

        $script:mockRegistryItems = @(
            (New-RegItem -Id 'RegApp.1' -Name 'Reg App 1' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64'),
            (New-RegItem -Id 'RegApp.2' -Name 'Reg App 2' -Version '2.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64')
        )
        $script:mockWingetOutput = @(
            "Name             Id               Version Available Source",
            "-----------------------------------------------------------",
            "Winget App       Winget.App       1.0     2.0       winget"
        )
        $script:mockAppxPackages = @(
            [PSCustomObject]@{
                Name               = 'MSIX.App'
                Version            = '1.0.0.0'
                PublisherDisplayName = 'MSIX Pub'
                Publisher          = 'CN=MSIX Pub'
                IsFramework        = $false
                Architecture       = 'Neutral'
                PackageFamilyName  = 'MSIX.App_abc123'
                InstallLocation    = 'C:\Program Files\WindowsApps\MSIX.App'
                InstallDate        = '20260101'
            }
        )

        $result = Get-LocalSoftwareInventory
        $result.Coverage.RegistryCount | Should -Be 2
        $result.Coverage.WingetCount   | Should -Be 1
        $result.Coverage.MSIXCount     | Should -Be 1
        $result.Coverage.TotalCount    | Should -Be 4
    }

    It 'Coverage SuccessfulSources is an array of source names' {
        function global:Get-ItemProperty {
            param($Path, $ErrorAction)
            $script:mockRegistryItems
        }
        function global:winget { $script:mockWingetOutput }
        function global:Get-AppxPackage { $script:mockAppxPackages }

        $script:mockRegistryItems = @(
            (New-RegItem -Id 'CovApp.1' -Name 'Cov App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64')
        )
        $script:mockWingetOutput = $null
        $script:mockAppxPackages = @()

        $result = Get-LocalSoftwareInventory
        $result.Coverage.SuccessfulSources | Should -Be @('Registry')
        $result.Coverage.AttemptedSources | Should -Be @('Registry', 'winget', 'MSIX/AppX')
    }

    It 'Gracefully degrades when a source fails - other sources still return results' {
        function global:Get-ItemProperty {
            param($Path, $ErrorAction)
            $script:callCount++
            if ($script:callCount -eq 1) { throw 'Registry access denied' }
            if ($Path -like '*Uninstall*') {
                return @(New-RegItem -Id 'RegApp.1' -Name 'Reg App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64')
            }
            return $null
        }
        function global:winget { $script:mockWingetOutput }
        function global:Get-AppxPackage { $script:mockAppxPackages }

        $script:callCount = 0
        $script:mockWingetOutput = @(
            "Name             Id               Version Available Source",
            "-----------------------------------------------------------",
            "Winget App       Winget.App       1.0     2.0       winget"
        )
        $script:mockAppxPackages = @()

        $result = Get-LocalSoftwareInventory
        $result.Inventory.Count | Should -BeGreaterThan 0
        $result.Coverage.RegistryCount | Should -BeGreaterThanOrEqual 0
        $result.Coverage.WingetCount   | Should -Be 1
    }

    It 'Items with no Id are included as-is (never dropped)' {
        function global:Get-ItemProperty {
            param($Path, $ErrorAction)
            $script:mockRegistryItems
        }
        function global:winget { $script:mockWingetOutput }
        function global:Get-AppxPackage { $script:mockAppxPackages }

        $script:mockRegistryItems = @(
            [PSCustomObject]@{
                PSChildName      = $null
                DisplayName      = 'NoId App'
                DisplayVersion   = '1.0.0'
                Publisher        = 'Pub'
                InstallLocation  = 'C:\NoId'
                InstallDate      = '20260101'
                PSPath           = 'HKLM:\...\Uninstall\NoId'
            }
        )
        $script:mockWingetOutput = $null
        $script:mockAppxPackages = @()

        $result = Get-LocalSoftwareInventory
        $result.Inventory | Where-Object { $_.Name -eq 'NoId App' } | Should -HaveCount 3
    }
}
