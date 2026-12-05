# Test file for Get-LocalSoftwareInventory (F-15: inventory dedupe/failures)
# Pester is imported by the test runner (CI workflow)
# Under Pester v6 / PowerShell 5.1, Mock works with dot-sourced functions
# when dot-sourced at BeforeAll level (see Kev.Tests.ps1 pattern).
# Get-LocalSoftwareInventory delegates to wrapper functions so tests can Mock
# those instead of built-in cmdlets / external executables.
#
# Get-LocalSoftwareInventoryRegistry is called once per registry path.
# The mock returns only items whose SourcePath starts with the requested path
# prefix so each path sees only its own items.

Describe "Get-LocalSoftwareInventory - F-15 Inventory Dedupe/Failures" {
    BeforeAll {
        # Dot-source the function under test (includes wrapper functions)
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\2.Get-LocalSoftwareInventory.ps1')

        # Helper to build a fake registry uninstall item (scoped to Describe, not global)
        function New-RegItem {
            param([string]$Id, [string]$Name, [string]$Version, [string]$Publisher, [string]$Scope, [string]$Arch, [string]$Path)
            [PSCustomObject]@{
                PSChildName      = $Id
                DisplayName      = $Name
                DisplayVersion   = $Version
                Publisher        = $Publisher
                InstallLocation  = "C:\Program Files\$Name"
                InstallDate      = '20260101'
                PSPath           = $Path
                SourcePath       = $Path
            }
        }
    }

    It 'Deduplicates by (Id, Scope, Architecture) - same Id+scope+arch appears once' {
        $pathHKLM1 = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TestApp.1'
        $pathHKLM2 = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TestApp.1_dup'

        $mockRegistryItems = @(
            (New-RegItem -Id 'TestApp.1' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64' -Path $pathHKLM1),
            (New-RegItem -Id 'TestApp.1' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64' -Path $pathHKLM2)
        )

        Mock Get-LocalSoftwareInventoryRegistry {
            param($Paths)
            $path = $Paths[0]
            $prefix = $path -replace '\*$', ''
            $mockRegistryItems | Where-Object { $_.SourcePath -like "${prefix}*" }
        }
        Mock Get-LocalSoftwareInventoryWinget   { $null }
        Mock Get-LocalSoftwareInventoryAppx     { @() }

        $result = Get-LocalSoftwareInventory
        $result.Inventory | Where-Object { $_.Id -eq 'TestApp.1' } | Should -HaveCount 1
    }

    It 'Preserves same Id with different Scope as separate entries' {
        $pathHKLM  = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TestApp.2'
        $pathHKCU  = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TestApp.2'

        $mockRegistryItems = @(
            (New-RegItem -Id 'TestApp.2' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64' -Path $pathHKLM),
            (New-RegItem -Id 'TestApp.2' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'User' -Arch 'x64' -Path $pathHKCU)
        )

        Mock Get-LocalSoftwareInventoryRegistry {
            param($Paths)
            $path = $Paths[0]
            $prefix = $path -replace '\*$', ''
            $mockRegistryItems | Where-Object { $_.SourcePath -like "${prefix}*" }
        }
        Mock Get-LocalSoftwareInventoryWinget   { $null }
        Mock Get-LocalSoftwareInventoryAppx     { @() }

        $result = Get-LocalSoftwareInventory
        $result.Inventory | Where-Object { $_.Id -eq 'TestApp.2' } | Should -HaveCount 2
    }

    It 'Preserves same Id with different Architecture as separate entries' {
        $pathHKLMx64 = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\TestApp.3'
        $pathHKLMx86 = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\TestApp.3'

        $mockRegistryItems = @(
            (New-RegItem -Id 'TestApp.3' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64' -Path $pathHKLMx64),
            (New-RegItem -Id 'TestApp.3' -Name 'Test App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x86' -Path $pathHKLMx86)
        )

        Mock Get-LocalSoftwareInventoryRegistry {
            param($Paths)
            $path = $Paths[0]
            $prefix = $path -replace '\*$', ''
            $mockRegistryItems | Where-Object { $_.SourcePath -like "${prefix}*" }
        }
        Mock Get-LocalSoftwareInventoryWinget   { $null }
        Mock Get-LocalSoftwareInventoryAppx     { @() }

        $result = Get-LocalSoftwareInventory
        $result.Inventory | Where-Object { $_.Id -eq 'TestApp.3' } | Should -HaveCount 2
    }

    It 'Reports per-source counts correctly' {
        $pathHKLM  = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RegApp.1'
        $pathHKLMx = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\RegApp.2'

        $mockRegistryItems = @(
            (New-RegItem -Id 'RegApp.1' -Name 'Reg App 1' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64' -Path $pathHKLM),
            (New-RegItem -Id 'RegApp.2' -Name 'Reg App 2' -Version '2.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64' -Path $pathHKLMx)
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
            $mockRegistryItems | Where-Object { $_.SourcePath -like "${prefix}*" }
        }
        Mock Get-LocalSoftwareInventoryWinget {
            param($Scope)
            if ($Scope -eq 'user') { return $mockWingetOutput }
            return @()
        }
        Mock Get-LocalSoftwareInventoryAppx     { $mockAppxPackages }

        $result = Get-LocalSoftwareInventory
        $result.Coverage.RegistryCount | Should -Be 2
        $result.Coverage.WingetCount   | Should -Be 1
        $result.Coverage.MSIXCount     | Should -Be 1
        $result.Coverage.TotalCount    | Should -Be 4
    }

    It 'Coverage SuccessfulSources is an array of source names' {
        $pathHKLM  = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CovApp.1'

        $mockRegistryItems = @(
            (New-RegItem -Id 'CovApp.1' -Name 'Cov App' -Version '1.0.0' -Publisher 'Pub' -Scope 'Machine' -Arch 'x64' -Path $pathHKLM)
        )

        Mock Get-LocalSoftwareInventoryRegistry {
            param($Paths)
            $path = $Paths[0]
            $prefix = $path -replace '\*$', ''
            $mockRegistryItems | Where-Object { $_.SourcePath -like "${prefix}*" }
        }
        Mock Get-LocalSoftwareInventoryWinget   { $null }
        Mock Get-LocalSoftwareInventoryAppx     { @() }

        $result = Get-LocalSoftwareInventory
        $result.Coverage.SuccessfulSources | Should -Be @('Registry')
        $result.Coverage.AttemptedSources | Should -Be @('Registry', 'winget', 'MSIX/AppX')
    }

    It 'Gracefully degrades when a source fails - records FailedSources and keeps other sources' {
        Mock Get-LocalSoftwareInventoryRegistry { throw 'Registry access denied' }
        Mock Get-LocalSoftwareInventoryWinget   {
            param($Scope)
            if ($Scope -eq 'user') {
                return @(
                    "Name             Id               Version Available Source",
                    "-----------------------------------------------------------",
                    "Winget App       Winget.App       1.0     2.0       winget"
                )
            }
            return @()
        }
        Mock Get-LocalSoftwareInventoryAppx     { @() }

        $result = Get-LocalSoftwareInventory
        $result.Inventory.Count | Should -BeGreaterThan 0
        $result.Coverage.RegistryCount | Should -Be 0
        $result.Coverage.WingetCount   | Should -Be 1
        $result.Coverage.FailedSources | Should -Contain 'Registry'
    }

    It 'Items with no Id are included as-is (never dropped)' {
        $pathHKLM = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NoId'

        $mockRegistryItems = @(
            [PSCustomObject]@{
                PSChildName      = $null
                SourcePath       = $pathHKLM
                DisplayName      = 'NoId App'
                DisplayVersion   = '1.0.0'
                Publisher        = 'Pub'
                InstallLocation  = 'C:\NoId'
                InstallDate      = '20260101'
            }
        )

        Mock Get-LocalSoftwareInventoryRegistry {
            param($Paths)
            $path = $Paths[0]
            $prefix = $path -replace '\*$', ''
            $mockRegistryItems | Where-Object { $_.SourcePath -like "${prefix}*" }
        }
        Mock Get-LocalSoftwareInventoryWinget   { $null }
        Mock Get-LocalSoftwareInventoryAppx     { @() }

        $result = Get-LocalSoftwareInventory
        $result.Inventory | Where-Object { $_.Name -eq 'NoId App' } | Should -HaveCount 1
    }

    It 'Parses winget Version without leaking Available column (CI-02)' {
        Mock Get-LocalSoftwareInventoryRegistry { @() }
        Mock Get-LocalSoftwareInventoryWinget {
            param($Scope)
            if ($Scope -eq 'machine') {
                return @(
                    "Name             Id               Version         Available       Source",
                    "------------------------------------------------------------------------",
                    "Google Chrome    Google.Chrome    158.0.8127.89   158.0.8127.108  winget"
                )
            }
            return @()
        }
        Mock Get-LocalSoftwareInventoryAppx { @() }

        $result = Get-LocalSoftwareInventory
        $chrome = $result.Inventory | Where-Object { $_.Id -eq 'Google.Chrome' } | Select-Object -First 1
        $chrome | Should -Not -BeNullOrEmpty
        $chrome.Version | Should -Be '158.0.8127.89'
    }

    It 'INV-09 (R6-07): Tags cross-source duplicates with NormalizedKey and DuplicateOf while keeping per-source transparency' {
        $pathHKLM = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Git'
        $mockRegistryItems = @(
            [PSCustomObject]@{
                PSChildName     = 'Git_is1'
                SourcePath      = $pathHKLM
                DisplayName     = 'Git'
                DisplayVersion  = '2.56.1'
                Publisher       = 'The Git Development Community'
                InstallLocation = 'C:\Program Files\Git'
                InstallDate     = '20260101'
            }
        )
        Mock Get-LocalSoftwareInventoryRegistry {
            param($Paths)
            $prefix = $Paths[0] -replace '\*$', ''
            $mockRegistryItems | Where-Object { $_.SourcePath -like "${prefix}*" }
        }
        Mock Get-LocalSoftwareInventoryWinget {
            param($Scope)
            if ($Scope -eq 'machine') {
                return @(
                    "Name    Id          Version  Source",
                    "-----------------------------------",
                    "Git     Git.Git     2.56.1   winget"
                )
            }
            return @()
        }
        Mock Get-LocalSoftwareInventoryAppx { @() }

        $result = Get-LocalSoftwareInventory
        $regGit = $result.Inventory | Where-Object { $_.Source -eq 'Registry' -and $_.Name -eq 'Git' } | Select-Object -First 1
        $wgGit  = $result.Inventory | Where-Object { $_.Source -eq 'winget' -and $_.Name -eq 'Git' } | Select-Object -First 1

        $regGit.NormalizedKey | Should -Be 'git|2.56.1'
        $wgGit.NormalizedKey | Should -Be 'git|2.56.1'
        $regGit.DuplicateOf | Should -BeNullOrEmpty
        $wgGit.DuplicateOf | Should -Be 'Registry:Git_is1'
        $result.Coverage.TotalCount | Should -Be 2
        $result.Coverage.CrossSourceDuplicateCount | Should -Be 1
        $result.Coverage.UniqueAppCount | Should -Be 1
    }
}
