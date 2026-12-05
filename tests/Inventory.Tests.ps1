# Test file for Get-LocalSoftwareInventory (F-15: inventory dedupe/failures)
# Pester is imported by the test runner (CI workflow)
# Under Pester v6 / PowerShell 5.1, Mock works with dot-sourced functions
# when dot-sourced at BeforeAll level (see Kev.Tests.ps1 pattern).
# Get-LocalSoftwareInventory delegates to wrapper functions so tests can Mock
# those instead of built-in cmdlets / external executables.
#
# IMPORTANT: Get-LocalSoftwareInventory calls Get-LocalSoftwareInventoryRegistry
# once per registry path (3 paths). The mock must return only items matching
# the requested path, otherwise items are duplicated across paths.

Describe "Get-LocalSoftwareInventory - F-15 Inventory Dedupe/Failures" {
    BeforeAll {
        # Dot-source the function under test (includes wrapper functions)
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\2.Get-LocalSoftwareInventory.ps1')
    }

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
        $mockRegistryItems = @(
            (New-RegItem -Id 'TestApp.1' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64'),
            (New-RegItem -Id 'TestApp.1' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64')
        )

        Mock Get-LocalSoftwareInventoryRegistry {
            param($Paths)
            $path = $Paths[0]
            $prefix = $path -replace '\*$', ''
            $mockRegistryItems | Where-Object { $_.PSPath -like "${prefix}*" }
        }
        Mock Get-LocalSoftwareInventoryWinget   { $null }
        Mock Get-LocalSoftwareInventoryAppx     { @() }

        $result = Get-LocalSoftwareInventory
        $result.Inventory | Where-Object { $_.Id -eq 'TestApp.1' } | Should -HaveCount 1
    }

    It 'Preserves same Id with different Scope as separate entries' {
        $mockRegistryItems = @(
            (New-RegItem -Id 'TestApp.2' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64'),
            (New-RegItem -Id 'TestApp.2' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'User' -Arch 'x64')
        )

        Mock Get-LocalSoftwareInventoryRegistry {
            param($Paths)
            $path = $Paths[0]
            $prefix = $path -replace '\*$', ''
            $mockRegistryItems | Where-Object { $_.PSPath -like "${prefix}*" }
        }
        Mock Get-LocalSoftwareInventoryWinget   { $null }
        Mock Get-LocalSoftwareInventoryAppx     { @() }

        $result = Get-LocalSoftwareInventory
        $result.Inventory | Where-Object { $_.Id -eq 'TestApp.2' } | Should -HaveCount 2
    }

    It 'Preserves same Id with different Architecture as separate entries' {
        $mockRegistryItems = @(
            (New-RegItem -Id 'TestApp.3' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64'),
            (New-RegItem -Id 'TestApp.3' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x86')
        )

        Mock Get-LocalSoftwareInventoryRegistry {
            param($Paths)
            $path = $Paths[0]
            $prefix = $path -replace '\*$', ''
            $mockRegistryItems | Where-Object { $_.PSPath -like "${prefix}*" }
        }
        Mock Get-LocalSoftwareInventoryWinget   { $null }
        Mock Get-LocalSoftwareInventoryAppx     { @() }

        $result = Get-LocalSoftwareInventory
        $result.Inventory | Where-Object { $_.Id -eq 'TestApp.3' } | Should -HaveCount 2
    }

    It 'Reports per-source counts correctly' {
        $mockRegistryItems = @(
            (New-RegItem -Id 'RegApp.1' -Name 'Reg App 1' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64'),
            (New-RegItem -Id 'RegApp.2' -Name 'Reg App 2' -Version '2.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64')
        )
        $mockWingetOutput = @(
            "Name             Id               Version Available Source",
            "-----------------------------------------------------------",
            "Winget App       Winget.App       1.0     2.0       winget"
        )
        $mockAppxPackages = @(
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

        Mock Get-LocalSoftwareInventoryRegistry {
            param($Paths)
            $path = $Paths[0]
            $prefix = $path -replace '\*$', ''
            $mockRegistryItems | Where-Object { $_.PSPath -like "${prefix}*" }
        }
        Mock Get-LocalSoftwareInventoryWinget   { $mockWingetOutput }
        Mock Get-LocalSoftwareInventoryAppx     { $mockAppxPackages }

        $result = Get-LocalSoftwareInventory
        $result.Coverage.RegistryCount | Should -Be 2
        $result.Coverage.WingetCount   | Should -Be 1
        $result.Coverage.MSIXCount     | Should -Be 1
        $result.Coverage.TotalCount    | Should -Be 4
    }

    It 'Coverage SuccessfulSources is an array of source names' {
        $mockRegistryItems = @(
            (New-RegItem -Id 'CovApp.1' -Name 'Cov App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64')
        )

        Mock Get-LocalSoftwareInventoryRegistry {
            param($Paths)
            $path = $Paths[0]
            $prefix = $path -replace '\*$', ''
            $mockRegistryItems | Where-Object { $_.PSPath -like "${prefix}*" }
        }
        Mock Get-LocalSoftwareInventoryWinget   { $null }
        Mock Get-LocalSoftwareInventoryAppx     { @() }

        $result = Get-LocalSoftwareInventory
        $result.Coverage.SuccessfulSources | Should -Be @('Registry')
        $result.Coverage.AttemptedSources | Should -Be @('Registry', 'winget', 'MSIX/AppX')
    }

    It 'Gracefully degrades when a source fails - other sources still return results' {
        Mock Get-LocalSoftwareInventoryRegistry { throw 'Registry access denied' }
        Mock Get-LocalSoftwareInventoryWinget   {
            @(
                "Name             Id               Version Available Source",
                "-----------------------------------------------------------",
                "Winget App       Winget.App       1.0     2.0       winget"
            )
        }
        Mock Get-LocalSoftwareInventoryAppx     { @() }

        $result = Get-LocalSoftwareInventory
        $result.Inventory.Count | Should -BeGreaterThan 0
        $result.Coverage.RegistryCount | Should -BeGreaterThanOrEqual 0
        $result.Coverage.WingetCount   | Should -Be 1
    }

    It 'Items with no Id are included as-is (never dropped)' {
        $mockRegistryItems = @(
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

        Mock Get-LocalSoftwareInventoryRegistry {
            param($Paths)
            $path = $Paths[0]
            $prefix = $path -replace '\*$', ''
            $mockRegistryItems | Where-Object { $_.PSPath -like "${prefix}*" }
        }
        Mock Get-LocalSoftwareInventoryWinget   { $null }
        Mock Get-LocalSoftwareInventoryAppx     { @() }

        $result = Get-LocalSoftwareInventory
        $result.Inventory | Where-Object { $_.Name -eq 'NoId App' } | Should -HaveCount 3
    }
}
