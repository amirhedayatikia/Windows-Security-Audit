# Unit tests for Remote / Fleet Audit Milestone RM0 (RA-01, RA-02, RA-04) & R13-01

Describe "Remote Audit RM0 - Facts Contract & Execution Context" {
    BeforeAll {
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\0.Invoke-AuditRestMethod.ps1')
        . (Join-Path $repoRoot 'functions\0.New-AssessmentResult.ps1')
        . (Join-Path $repoRoot 'functions\1.Get-WindowsBuildInfo.ps1')
        . (Join-Path $repoRoot 'functions\2.Get-LocalSoftwareInventory.ps1')
        . (Join-Path $repoRoot 'functions\3.Get-KevVulnerabilityStatus.ps1')
        . (Join-Path $repoRoot 'functions\6.Get-WingetUpdate.ps1')
        . (Join-Path $repoRoot 'functions\7.Test-SecurityFeature.ps1')
        . (Join-Path $repoRoot 'functions\8.New-AuditReport.ps1')
        . (Join-Path $repoRoot 'functions\9.Get-PendingWindowsUpdate.ps1')
        . (Join-Path $repoRoot 'functions\12.ConvertTo-AuditFacts.ps1')
    }

    BeforeEach {
        Mock Get-AuditCurrentIdentity {
            return [PSCustomObject]@{ UserSid = 'S-1-5-21-1001'; IsAdmin = $true }
        }
        Mock Test-AuditIs64BitProcess { return $true }
        Mock Test-AuditIs64BitOS { return $true }
        Mock Get-WindowsBuildInfo {
            return [PSCustomObject]@{
                OSCaption      = 'Microsoft Windows 11 Pro'
                BuildNumber    = 26300
                UBR            = 9974
                FullVersion    = '10.0.26300.9974'
                FullBuild      = '10.0.26300.9974'
                DisplayVersion = '26H2'
                Channel        = 'Release'
                InstallDate    = (Get-Date).AddDays(-30)
                LastBoot       = (Get-Date).AddHours(-2)
                Architecture   = 'x64'
                Edition        = 'Professional'
            }
        }
        Mock Test-SecurityFeature {
            return @(
                [PSCustomObject]@{ CheckId = 'SEC-ELEV-001'; Name = 'Administrator Privileges'; Status = 'PASS'; Severity = 'Informational'; Summary = 'Admin'; Reason = 'Admin'; Evidence = @(); Source = 'Test'; Timestamp = (Get-Date).ToString('o'); Confidence = 'High'; Items = @(); Error = $null },
                [PSCustomObject]@{ CheckId = 'SEC-WD-001'; Name = 'Windows Defender'; Status = 'PASS'; Severity = 'Informational'; Summary = 'OK'; Reason = 'OK'; Evidence = @('AntivirusEnabled: True'); Source = 'Test'; Timestamp = (Get-Date).ToString('o'); Confidence = 'High'; Items = @(); Error = $null }
            )
        }
        Mock Get-LocalSoftwareInventory {
            return [PSCustomObject]@{
                Inventory = @(
                    [PSCustomObject]@{ Name = 'SecretCorp App'; Version = '1.2.3'; Publisher = 'SecretCorp'; Source = 'Registry'; Scope = 'Machine'; Architecture = 'x64'; Id = 'SecretCorp.App'; NormalizedKey = 'secretcorp app|1.2.3'; DuplicateOf = $null }
                )
                Coverage = [PSCustomObject]@{ TotalCount = 1; UniqueAppCount = 1; CrossSourceDuplicateCount = 0; SuccessfulSources = @('Registry'); AttemptedSources = @('Registry'); RegistryCount = 1; WingetCount = 0; MSIXCount = 0 }
            }
        }
        Mock Get-PendingWindowsUpdate {
            return [PSCustomObject]@{ Status = 'NOT AFFECTED'; Items = @(); PendingReboot = $false; Reason = 'None'; Error = $null }
        }
        Mock Get-WingetUpdate {
            return [PSCustomObject]@{ Status = 'NoUpdates'; Items = @(); Reason = 'Up to date'; Error = $null }
        }
        Mock Get-KevVulnerabilityStatus { return @() }
    }

    It 'RA-01a: ConvertTo-AuditFact emits valid win11-cve-audit-facts-v1 schema with typed fields and GUID auditId' {
        $data = Get-AuditData -SkipKev
        $json = ConvertTo-AuditFact -Data $data -Transport 'ssh' -InventoryMode 'Summary'
        $obj = $json | ConvertFrom-Json

        $obj.schema | Should -Be 'win11-cve-audit-facts'
        $obj.schemaVersion | Should -Be 1
        [guid]::TryParse($obj.auditId, [ref]([guid]::Empty)) | Should -Be $true
        $obj.auditUtc | Should -Match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$'
        $obj.tool.name | Should -Be 'win11-cve-audit'
        $obj.device.buildNumber | Should -Be 26300
        $obj.device.ubr | Should -Be 9974
        $obj.device.displayVersion | Should -Be '26H2'
        $obj.context.transport | Should -Be 'ssh'
        $obj.context.executionContext | Should -Be 'Administrator'
        $obj.context.is64BitProcess | Should -Be $true
        $obj.coverage.completed | Should -Be 1
        $obj.coverage.total | Should -Be 1
        ($obj.coverage.limitations -join '; ') | Should -Match 'KEV: deferred to central assessment'
        $obj.auditComplete | Should -Be $true
    }

    It 'RA-01b: Entry script win11-cve-audit.ps1 exposes -Mode, -Quiet, -InventoryMode, and -Transport parameters' {
        $scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'win11-cve-audit.ps1'
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
        $errors.Count | Should -Be 0

        $params = @{}
        foreach ($p in $ast.ParamBlock.Parameters) {
            $params[$p.Name.VariablePath.UserPath] = $p
        }

        $params.ContainsKey('Mode') | Should -Be $true
        $params.ContainsKey('Quiet') | Should -Be $true
        $params.ContainsKey('InventoryMode') | Should -Be $true
        $params.ContainsKey('Transport') | Should -Be $true
        $params['Quiet'].StaticType.Name | Should -Be 'SwitchParameter'
    }

    It 'RA-01d / RA-04: Inventory Summary, Hashed, and None modes omit plain app names and never leak secrets' {
        $data = Get-AuditData -SkipKev

        $summaryJson = ConvertTo-AuditFact -Data $data -InventoryMode 'Summary'
        $summaryJson | Should -Not -Match 'SecretCorp App'
        ($summaryJson | ConvertFrom-Json).inventory.mode | Should -Be 'Summary'
        @((($summaryJson | ConvertFrom-Json).inventory.items)).Count | Should -Be 0

        $hashedJson = ConvertTo-AuditFact -Data $data -InventoryMode 'Hashed'
        $hashedJson | Should -Not -Match 'SecretCorp App'
        $hashedObj = $hashedJson | ConvertFrom-Json
        @($hashedObj.inventory.items).Count | Should -Be 1
        $hashedObj.inventory.items[0].hash | Should -Match '^[0-9a-f]{64}$'

        $noneJson = ConvertTo-AuditFact -Data $data -InventoryMode 'None'
        $noneJson | Should -Not -Match 'SecretCorp App'
        @((($noneJson | ConvertFrom-Json).inventory.items)).Count | Should -Be 0

        $fullJson = ConvertTo-AuditFact -Data $data -InventoryMode 'Full'
        $fullJson | Should -Match 'SecretCorp App'
    }

    It 'RA-02a/b/c: Get-AuditExecutionContext distinguishes SYSTEM (S-1-5-18), Administrator, and StandardUser' {
        Mock Get-AuditCurrentIdentity { return [PSCustomObject]@{ UserSid = 'S-1-5-18'; IsAdmin = $true } }
        $sys = Get-AuditExecutionContext
        $sys.ExecutionContext | Should -Be 'SYSTEM'
        $sys.IsElevated | Should -Be $true

        Mock Get-AuditCurrentIdentity { return [PSCustomObject]@{ UserSid = 'S-1-5-21-500'; IsAdmin = $true } }
        $adm = Get-AuditExecutionContext
        $adm.ExecutionContext | Should -Be 'Administrator'
        $adm.IsElevated | Should -Be $true

        Mock Get-AuditCurrentIdentity { return [PSCustomObject]@{ UserSid = 'S-1-5-21-1001'; IsAdmin = $false } }
        $std = Get-AuditExecutionContext
        $std.ExecutionContext | Should -Be 'StandardUser'
        $std.IsElevated | Should -Be $false
    }

    It 'RA-02d: 32-bit PowerShell on 64-bit Windows records CollectionFailures and forces AuditComplete=false' {
        Mock Test-AuditIs64BitProcess { return $false }
        Mock Test-AuditIs64BitOS { return $true }

        $data = Get-AuditData -SkipKev
        $data.AuditComplete | Should -Be $false
        ($data.CollectionFailures -join '; ') | Should -Match '32-bit PowerShell on 64-bit Windows'

        $facts = (ConvertTo-AuditFact -Data $data) | ConvertFrom-Json
        $facts.auditComplete | Should -Be $false
        $facts.context.is64BitProcess | Should -Be $false
        ($facts.collectionFailures -join '; ') | Should -Match '32-bit PowerShell on 64-bit Windows'
    }

    It 'R13-01: ConvertFrom-AuditNvdKey emits a warning for unsupported key types instead of ignoring silently' {
        $warnings = @()
        $null = ConvertFrom-AuditNvdKey -InputKey 12345 -WarningVariable warnings -WarningAction SilentlyContinue
        ($warnings -join '; ') | Should -Match 'unsupported type'
    }
}
