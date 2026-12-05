# Test file for winget upgrade output parsing and availability check
# Pester is imported by the test runner (CI workflow)

Describe "ConvertFrom-WingetUpgradeOutput" {
    BeforeEach {
        # Dot-source internal functions needed by tests
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\0.New-AssessmentResult.ps1')
        . (Join-Path $repoRoot 'functions\6.Get-WingetUpdate.ps1')
        . (Join-Path $repoRoot 'functions\3.Get-KevVulnerabilityStatus.ps1')
        . (Join-Path $repoRoot 'functions\0.Invoke-AuditRestMethod.ps1')
        . (Join-Path $repoRoot 'functions\4.Compare-Version.ps1')
    }

    It 'Distinguishes a successful zero-update scan' {
        $output = @(
            "Name             Id               Version Available Source",
            "-----------------------------------------------------------",
            "No installed package found matching input criteria."
        )
        $result = ConvertFrom-WingetUpgradeOutput -Output $output -Stderr $null -ExitCode 0
        $result.Status | Should -Be "NoUpdates"
        $result.Items.Count | Should -Be 0
        $result.Reason | Should -Be "No winget packages have available upgrades"
    }

    It 'Returns available updates from valid output' {
        $output = @(
            "Name             Id               Version Available Source",
            "-----------------------------------------------------------",
            "Example Package  Example.Package  1.0     2.0       winget"
        )
        $result = ConvertFrom-WingetUpgradeOutput -Output $output -Stderr $null -ExitCode 0
        $result.Status | Should -Be "UpdatesAvailable"
        $result.Items.Count | Should -Be 1
    }

    It 'Returns ParseError for empty output' {
        $output = @()
        $result = ConvertFrom-WingetUpgradeOutput -Output $output -Stderr $null -ExitCode 0
        $result.Status | Should -Be "ParseError"
    }

    It 'Multi-word package names parse correctly' {
        $output = @(
            "Name             Id               Version Available Source",
            "-----------------------------------------------------------",
            "Example Package  Example.Package  1.0     2.0       winget"
        )
        $result = ConvertFrom-WingetUpgradeOutput -Output $output -Stderr $null -ExitCode 0
        $result.Items.Count | Should -Be 1
        $result.Items[0].Name | Should -Be "Example Package"
    }

    It 'Returns SourceError when output indicates source failure' {
        $output = @(
            "Name             Id               Version Available Source",
            "-----------------------------------------------------------",
            "Error: Source 'winget' not found."
        )
        $result = ConvertFrom-WingetUpgradeOutput -Output $output -Stderr "Error: Source 'winget' not found." -ExitCode 1
        $result.Status | Should -Be "SourceError"
    }

    It 'Returns ParseError for unrecognized successful output' {
        $output = @(
            "Name             Id               Version Available Source",
            "-----------------------------------------------------------",
            "Weird output that doesn't match"
        )
        $result = ConvertFrom-WingetUpgradeOutput -Output $output -Stderr $null -ExitCode 0
        $result.Status | Should -Be "ParseError"
    }

    It 'Strips CR spinner prefixes and parses 4-column --source winget output' {
        $output = @(
            "   - \ | / `rName          Id                      Version Available",
            "-------------------------------------------------------",
            "Cherry Studio kangfenmao.CherryStudio 2.2.3   2.2.6",
            "GitHub CLI    GitHub.cli              2.106.0 2.106.1",
            "2 upgrades available."
        )
        $result = ConvertFrom-WingetUpgradeOutput -Output $output -Stderr $null -ExitCode 0
        $result.Status | Should -Be "UpdatesAvailable"
        $result.Items.Count | Should -Be 2
        $result.Items[0].Name | Should -Be "Cherry Studio"
        $result.Items[0].Id | Should -Be "kangfenmao.CherryStudio"
        $result.Items[0].InstalledVersion | Should -Be "2.2.3"
        $result.Items[0].AvailableVersion | Should -Be "2.2.6"
    }
}

Describe "Get-WingetUpdate availability check" {
    BeforeAll {
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\6.Get-WingetUpdate.ps1')
        . (Join-Path $repoRoot 'functions\3.Get-KevVulnerabilityStatus.ps1')
    }

    It 'Returns Unavailable when winget executable is missing' {
        $result = Get-WingetUpdate -WinGetPath "nonexistent_winget.exe"
        $result.Status | Should -Be "Unavailable"
    }

    It 'Returns ExecutionFailed when Invoke-WingetProcess times out (CI-03)' {
        Mock Invoke-WingetProcess {
            return [PSCustomObject]@{
                ExitCode       = $null
                StandardOutput = $null
                StandardError  = 'winget upgrade timed out after 120 seconds'
                ProcessFailed  = $true
            }
        }

        $result = Get-WingetUpdate -WinGetPath "powershell.exe"
        $result.Status | Should -Be "ExecutionFailed"
        $result.Error | Should -Match "timed out"
    }
}