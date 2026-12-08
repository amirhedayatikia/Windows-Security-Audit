# Test file for Report generation and Assessment Result Model
# Pester is imported by the test runner (CI workflow)

Describe "New-AssessmentResult - MODEL-01" {
    BeforeEach {
        # Dot-source the helper functions
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\0.New-AssessmentResult.ps1')
    }

    It 'Returns all required properties with valid statuses' {
        $result = New-AssessmentResult `
            -CheckId "TEST-001" `
            -Name "Test Check" `
            -Status "PASS" `
            -Severity "Informational" `
            -Summary "Test passed" `
            -Reason "Test reason" `
            -Evidence @("Evidence 1", "Evidence 2") `
            -Source "Test Source" `
            -Confidence "High" `
            -Items @("item1")

        $result.CheckId | Should -Be "TEST-001"
        $result.Name | Should -Be "Test Check"
        $result.Status | Should -Be "PASS"
        $result.Severity | Should -Be "Informational"
        $result.Summary | Should -Be "Test passed"
        $result.Reason | Should -Be "Test reason"
        $result.Evidence | Should -Be @("Evidence 1", "Evidence 2")
        $result.Source | Should -Be "Test Source"
        $result.Timestamp | Should -Not -BeNullOrEmpty
        $result.Confidence | Should -Be "High"
        $result.Items | Should -Not -BeNullOrEmpty
        $result.Error | Should -BeNullOrEmpty
    }

    It 'Accepts all valid status values' {
        $validStatuses = @('PASS','FAIL','VULNERABLE','PATCHED','NOT AFFECTED','UNKNOWN','ERROR','NOT APPLICABLE','NOT ASSESSED','REQUIRES ELEVATION')
        foreach ($status in $validStatuses) {
            $result = New-AssessmentResult `
                -CheckId "TEST-$status" `
                -Name "Test" `
                -Status $status `
                -Severity "Informational" `
                -Summary "Test" `
                -Reason "Test" `
                -Evidence @("Test") `
                -Source "Test" `
                -Confidence "High"
            $result.Status | Should -Be $status
        }
    }

    It 'Accepts all valid severity values' {
        $validSeverities = @('Critical','High','Medium','Low','Informational')
        foreach ($sev in $validSeverities) {
            $result = New-AssessmentResult `
                -CheckId "TEST-$sev" `
                -Name "Test" `
                -Status "PASS" `
                -Severity $sev `
                -Summary "Test" `
                -Reason "Test" `
                -Evidence @("Test") `
                -Source "Test" `
                -Confidence "High"
            $result.Severity | Should -Be $sev
        }
    }

    It 'Accepts all valid confidence values' {
        $validConfidences = @('High','Medium','Low','N/A')
        foreach ($conf in $validConfidences) {
            $result = New-AssessmentResult `
                -CheckId "TEST-$conf" `
                -Name "Test" `
                -Status "PASS" `
                -Severity "Informational" `
                -Summary "Test" `
                -Reason "Test" `
                -Evidence @("Test") `
                -Source "Test" `
                -Confidence $conf
            $result.Confidence | Should -Be $conf
        }
    }
}

Describe "Merge-AssessmentCounter" {
    BeforeEach {
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\0.New-AssessmentResult.ps1')
    }

    It 'Counts each status correctly' {
        $results = @(
            (New-AssessmentResult -CheckId "1" -Name "A" -Status "PASS" -Severity "Informational" -Summary "s" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "High"),
            (New-AssessmentResult -CheckId "2" -Name "B" -Status "FAIL" -Severity "High" -Summary "s" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "High"),
            (New-AssessmentResult -CheckId "3" -Name "C" -Status "PASS" -Severity "Informational" -Summary "s" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "High"),
            (New-AssessmentResult -CheckId "4" -Name "D" -Status "UNKNOWN" -Severity "Low" -Summary "s" -Reason "r" -Evidence @("Test") -Source "s" -Confidence "Low")
        )

        $counters = Merge-AssessmentCounter -Results $results
        $counters.PASS | Should -Be 2
        $counters.FAIL | Should -Be 1
        $counters.UNKNOWN | Should -Be 1
    }
}

Describe "Get-CriticalFindingCount" {
    BeforeEach {
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\0.New-AssessmentResult.ps1')
    }

    It 'Sums FAIL, VULNERABLE, ERROR, UNKNOWN, REQUIRES ELEVATION' {
        $counters = @{
            FAIL = 2
            VULNERABLE = 3
            ERROR = 1
            UNKNOWN = 4
            'REQUIRES ELEVATION' = 2
            PASS = 10
            'NOT AFFECTED' = 5
            PATCHED = 7
        }
        $critical = Get-CriticalFindingCount -Counters $counters
        $critical | Should -Be 12  # 2+3+1+4+2
    }
}

Describe "Get-AssessmentOverallStatus" {
    BeforeEach {
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\0.New-AssessmentResult.ps1')
    }

    It 'Returns "Audit incomplete" when auditComplete is false' {
        $counters = @{ FAIL = 0; VULNERABLE = 0; ERROR = 0; UNKNOWN = 0; 'REQUIRES ELEVATION' = 0 }
        $status = Get-AssessmentOverallStatus -Counters $counters -AuditComplete $false
        $status | Should -Be "Audit incomplete"
    }

    It 'Returns "Critical findings" when critical > 0' {
        $counters = @{ FAIL = 1; VULNERABLE = 0; ERROR = 0; UNKNOWN = 0; 'REQUIRES ELEVATION' = 0 }
        $status = Get-AssessmentOverallStatus -Counters $counters -AuditComplete $true
        $status | Should -Be "Critical findings"
    }

    It 'Returns "No critical findings" when critical = 0' {
        $counters = @{ FAIL = 0; VULNERABLE = 0; ERROR = 0; UNKNOWN = 0; 'REQUIRES ELEVATION' = 0 }
        $status = Get-AssessmentOverallStatus -Counters $counters -AuditComplete $true
        $status | Should -Be "No critical findings"
    }
}

Describe "New-AuditReport & Get-AuditData - REP-01..REP-07" {
    BeforeAll {
        $repoRoot = Split-Path -Parent $PSScriptRoot
        . (Join-Path $repoRoot 'functions\0.New-AssessmentResult.ps1')
        . (Join-Path $repoRoot 'functions\1.Get-WindowsBuildInfo.ps1')
        . (Join-Path $repoRoot 'functions\2.Get-LocalSoftwareInventory.ps1')
        . (Join-Path $repoRoot 'functions\3.Get-KevVulnerabilityStatus.ps1')
        . (Join-Path $repoRoot 'functions\6.Get-WingetUpdate.ps1')
        . (Join-Path $repoRoot 'functions\7.Test-SecurityFeature.ps1')
        . (Join-Path $repoRoot 'functions\9.Get-PendingWindowsUpdate.ps1')
        . (Join-Path $repoRoot 'functions\8.New-AuditReport.ps1')
    }

    BeforeEach {
        Mock Get-WindowsBuildInfo {
            return [PSCustomObject]@{
                BuildNumber    = 26100
                UBR            = 33828
                FullBuild      = '10.0.26100.33828'
                FullVersion    = '10.0.26100.33828'
                Channel        = 'Release'
                InstallDate    = (Get-Date).AddMonths(-6)
                LastBoot       = (Get-Date).AddDays(-1)
                OSCaption      = 'Microsoft Windows 11 Pro'
                Version        = '10.0.26100'
                Edition        = 'Microsoft Windows 11 Pro'
                Architecture   = 'x64'
            }
        }
        Mock Test-SecurityFeature {
            return @(
                (New-AssessmentResult -CheckId 'SEC-ELEV-001' -Name 'Administrator Privileges' -Status 'PASS' -Severity 'Informational' -Summary 'OK' -Reason 'r' -Evidence @('e') -Source 's' -Confidence 'High'),
                (New-AssessmentResult -CheckId 'SEC-WD-001' -Name 'Windows Defender' -Status 'PASS' -Severity 'Informational' -Summary 'OK' -Reason 'r' -Evidence @('e') -Source 's' -Confidence 'High')
            )
        }
        Mock Get-LocalSoftwareInventory {
            return [PSCustomObject]@{
                Inventory = @(
                    [PSCustomObject]@{ Name = 'App1'; Version = '1.0'; Publisher = 'Pub'; Source = 'Registry'; Scope = 'Machine'; Architecture = 'x64'; Id = 'App1'; InstallLocation = 'C:\App1'; InstallDate = '20260101' }
                )
                Coverage = @{
                    TotalCount        = 1
                    AttemptedSources  = @('Registry', 'winget', 'MSIX/AppX')
                    SuccessfulSources = @('Registry')
                    FailedSources     = @()
                    RegistryCount     = 1
                    WingetCount       = 0
                    MSIXCount         = 0
                }
            }
        }
        Mock Get-PendingWindowsUpdate {
            return [PSCustomObject]@{
                CheckId          = 'SEC-WU-001'
                Name             = 'Pending Windows Updates'
                Status           = 'NOT AFFECTED'
                Severity         = 'Informational'
                Summary          = 'No updates'
                Reason           = '0 updates'
                Evidence         = @('0 updates')
                Source           = 'WUA'
                Timestamp        = (Get-Date).ToString('o')
                Confidence       = 'High'
                Items            = @()
                Error            = $null
                PendingReboot    = $false
                SearchCriteria   = 'IsInstalled=0 AND IsHidden=0'
                SearchResultCode = 2
            }
        }
        Mock Get-WingetUpdate {
            return [PSCustomObject]@{
                Status     = 'NoUpdates'
                Items      = @()
                Reason     = 'No upgrades'
                Error      = $null
                Timestamp  = (Get-Date).ToString('o')
                Confidence = 'High'
                Source     = 'winget'
            }
        }
        Mock Get-KevVulnerabilityStatus {
            return @(
                [PSCustomObject]@{
                    CVE                      = 'CVE-2026-11111'
                    Title                    = 'Test Patched CVE'
                    DateAdded                = [datetime]'2026-10-01'
                    CVSS                     = '7.8'
                    Severity                 = 'Important'
                    Vector                   = 'CVSS:3.1/AV:L'
                    Ransomware               = 'Unknown'
                    Status                   = 'PATCHED'
                    Confidence               = 'High'
                    FixedBuild               = '10.0.26100.30000'
                    KB                       = 'KB5000001'
                    InstalledUBR             = '10.0.26100.33828'
                    AffectedProduct          = 'Windows 11'
                    VulnerabilitySourceError = $null
                    ProductsError            = $null
                    AuditDate                = '2026-12-05'
                }
            )
        }
    }

    It 'REP-01: Null build info marks audit incomplete in Markdown and JSON (never No critical findings)' {
        Mock Get-WindowsBuildInfo { return $null }

        $mdPath = Join-Path $TestDrive 'rep01.md'
        $md = New-AuditReport -OutputPath $mdPath -Format Markdown
        $md | Should -Match 'Audit incomplete'
        $md | Should -Not -Match 'No critical findings'

        $jsonPath = Join-Path $TestDrive 'rep01.json'
        $jsonText = New-AuditReport -OutputPath $jsonPath -Format JSON
        $parsed = $jsonText | ConvertFrom-Json
        $parsed.auditMetadata.auditComplete | Should -Be $false
        $parsed.executiveSummary.overallStatus | Should -Be 'AUDIT_INCOMPLETE'
        $parsed.auditMetadata.auditErrors.Count | Should -BeGreaterThan 0
    }

    It 'REP-02: Null security features marks audit incomplete (F-04)' {
        Mock Test-SecurityFeature { return $null }

        $data = Get-AuditData
        $data.AuditComplete | Should -Be $false
        $data.CollectionFailures | Should -Contain 'Security features unavailable'

        $md = New-AuditReport -OutputPath (Join-Path $TestDrive 'rep02.md')
        $md | Should -Match 'Audit incomplete'
        $md | Should -Match 'Security features unavailable'
        $md | Should -Not -Match 'No critical findings'
    }

    It 'REP-03: Null inventory or null Windows Update marks audit incomplete (F-04)' {
        Mock Get-LocalSoftwareInventory { return $null }
        Mock Get-PendingWindowsUpdate { return $null }

        $data = Get-AuditData
        $data.AuditComplete | Should -Be $false
        $data.CollectionFailures | Should -Contain 'Application inventory unavailable'
        $data.CollectionFailures | Should -Contain 'Windows Update unavailable'
    }

    It 'REP-04: MSRC API lookup errors on KEV rows mark audit incomplete (R3-03)' {
        Mock Get-KevVulnerabilityStatus {
            return @(
                [PSCustomObject]@{
                    CVE                      = 'CVE-2026-99999'
                    Title                    = 'Failed Lookup CVE'
                    DateAdded                = [datetime]'2026-10-01'
                    CVSS                     = 'N/A'
                    Severity                 = 'Unknown'
                    Vector                   = ''
                    Ransomware               = 'Unknown'
                    Status                   = 'UNKNOWN'
                    Confidence               = 'Low'
                    FixedBuild               = 'N/A'
                    KB                       = 'N/A'
                    InstalledUBR             = '10.0.26100.33828'
                    AffectedProduct          = 'Windows 11'
                    VulnerabilitySourceError = 'MSRC SUG API lookup error: Connection timed out'
                    ProductsError            = $null
                    AuditDate                = '2026-12-05'
                }
            )
        }

        $data = Get-AuditData
        $data.AuditComplete | Should -Be $false
        ($data.CollectionFailures -join '; ') | Should -Match 'MSRC SUG API lookup failed'
    }

    It 'REP-05: Windows Update NOT AFFECTED does not inflate KEV Not Affected counter' {
        $data = Get-AuditData
        $countResult = Get-AuditCount -Data $data

        $countResult.Counts.KEV_NOT_AFFECTED | Should -Be 0
        $countResult.Counts['NOT AFFECTED'] | Should -Be 0
        $countResult.Counts.KEV_PATCHED | Should -Be 1
    }

    It 'REP-06: Clean mocked audit produces AuditComplete=true, No critical findings, and formatted dates (CI-04)' {
        $md = New-AuditReport -OutputPath (Join-Path $TestDrive 'rep06.md')
        $md | Should -Match 'No critical findings'
        $md | Should -Match 'CVE-2026-11111'
        $md | Should -Match 'PATCHED'
        $md | Should -Match '\| 2026-10-01 \|'
        $md | Should -Not -Match '10/01/2026 00:00:00'
        $md | Should -Match '\| Windows Update Agent \(COM\) \| Pending Windows Updates \| \d{4}-\d{2}-\d{2} \d{2}:\d{2} \|'
        $md | Should -Match '\| winget \| Package updates \| \d{4}-\d{2}-\d{2} \d{2}:\d{2} \|'

        $last = Get-LastAuditResult
        $last.AuditComplete | Should -Be $true
        $last.CriticalIssues | Should -Be 0
    }

    It 'REP-07: KEV feed exception produces KEV assessment ERROR and Audit incomplete' {
        Mock Get-KevVulnerabilityStatus { throw 'Feed download failed' }

        $md = New-AuditReport -OutputPath (Join-Path $TestDrive 'rep07.md')
        $md | Should -Match 'Audit incomplete'
        $md | Should -Match 'KEV assessment: ERROR'
        $md | Should -Not -Match 'No critical findings'
    }

    It 'REP-08 (CI-01): Single-row Pending Windows Updates table renders on one Markdown row' {
        Mock Get-PendingWindowsUpdate {
            return [PSCustomObject]@{
                CheckId          = 'SEC-WU-001'
                Name             = 'Pending Windows Updates'
                Status           = 'AFFECTED'
                Severity         = 'Medium'
                Summary          = '1 update pending'
                Reason           = '1 update'
                Evidence         = @('1 update')
                Source           = 'WUA'
                Timestamp        = (Get-Date).ToString('o')
                Confidence       = 'High'
                Items            = @(
                    [PSCustomObject]@{
                        Title    = 'Security Intelligence Update'
                        KB       = 'KB2267602'
                        Category = 'Definition Updates'
                        Severity = 'Unknown'
                        SizeMB   = 10.5
                    }
                )
                Error            = $null
                PendingReboot    = $false
                SearchCriteria   = 'IsInstalled=0 AND IsHidden=0'
                SearchResultCode = 2
            }
        }

        $md = New-AuditReport -OutputPath (Join-Path $TestDrive 'rep08.md')
        $md | Should -Match '\| Security Intelligence Update \| KB2267602 \| Definition Updates \| Unknown \| 10\.5 MB \|'
    }

    It 'REP-09a (R6-04): Hermetic Get-AuditData marks AuditComplete=false when BuildInfo is null' {
        Mock Get-WindowsBuildInfo { return $null }
        $d = Get-AuditData
        $d.AuditComplete | Should -Be $false
        ($d.CollectionFailures -join '; ') | Should -Match 'Build info unavailable'
    }

    It 'REP-09b (R6-04): Hermetic Get-AuditData marks AuditComplete=false when SecurityFeatures is empty' {
        Mock Test-SecurityFeature { return @() }
        $d = Get-AuditData
        $d.AuditComplete | Should -Be $false
        ($d.CollectionFailures -join '; ') | Should -Match 'Security features unavailable'
    }

    It 'REP-09c (R6-04): Hermetic Get-AuditData marks AuditComplete=false when Inventory is null' {
        Mock Get-LocalSoftwareInventory { return $null }
        $d = Get-AuditData
        $d.AuditComplete | Should -Be $false
        ($d.CollectionFailures -join '; ') | Should -Match 'Application inventory unavailable'
    }

    It 'REP-09d (R6-04): Hermetic Get-AuditData marks AuditComplete=false when Windows Update returns ERROR' {
        Mock Get-PendingWindowsUpdate {
            return [PSCustomObject]@{ Status = 'ERROR'; Items = @(); Error = 'WUA COM failed'; PendingReboot = $false }
        }
        $d = Get-AuditData
        $d.AuditComplete | Should -Be $false
        ($d.CollectionFailures -join '; ') | Should -Match 'Windows Update check failed'
    }

    It 'REP-09e (R6-04): Hermetic Get-AuditData marks AuditComplete=false when WinGet returns ExecutionFailed' {
        Mock Get-WingetUpdate {
            return [PSCustomObject]@{ Status = 'ExecutionFailed'; Items = @(); Reason = 'winget timed out'; Error = 'timeout' }
        }
        $d = Get-AuditData
        $d.AuditComplete | Should -Be $false
        ($d.CollectionFailures -join '; ') | Should -Match 'Winget update check failed'
    }

    It 'REP-10: Entry script win11-cve-audit.ps1 exposes expected CLI parameters and default-off ExitOnCriticalFindings' {
        $scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'win11-cve-audit.ps1'
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
        $errors.Count | Should -Be 0

        $params = @{}
        foreach ($p in $ast.ParamBlock.Parameters) {
            $params[$p.Name.VariablePath.UserPath] = $p
        }

        $params.ContainsKey('OutputPath') | Should -Be $true
        $params.ContainsKey('Format') | Should -Be $true
        $params.ContainsKey('LookbackMonths') | Should -Be $true
        $params.ContainsKey('RunTests') | Should -Be $true
        $params.ContainsKey('NonInteractive') | Should -Be $true
        $params.ContainsKey('ExitOnCriticalFindings') | Should -Be $true
        $params.ContainsKey('NvdApiKey') | Should -Be $true
        $params.ContainsKey('MaxNvdLookups') | Should -Be $true
        $params.ContainsKey('NotApplicableMinAgeDays') | Should -Be $true
        $params['ExitOnCriticalFindings'].StaticType.Name | Should -Be 'SwitchParameter'
        $params['ExitOnCriticalFindings'].DefaultValue | Should -BeNullOrEmpty
        $params['LookbackMonths'].DefaultValue.Value | Should -Be 12
    }

    It 'REP-11 (R8-01): UNKNOWN KEV entries are shown in Executive Summary, Overall line, and Unknown KEV reasons' {
        Mock Get-KevVulnerabilityStatus {
            return @(
                [PSCustomObject]@{
                    CVE                      = 'CVE-2026-85880'
                    Title                    = 'Heap Buffer Overflow'
                    DateAdded                = [datetime]'2026-09-08'
                    CVSS                     = 'N/A'
                    Severity                 = 'Unknown'
                    Vector                   = ''
                    Ransomware               = 'Unknown'
                    Status                   = 'UNKNOWN'
                    Confidence               = 'Low'
                    ConfidenceReason         = 'Target OS (Windows 11) not explicitly listed in MSRC SUG advisories for CVE-2026-85880'
                    FixedBuild               = 'N/A'
                    KB                       = 'N/A'
                    InstalledUBR             = '10.0.26300.9974'
                    AffectedProduct          = 'Windows 11'
                    VulnerabilitySourceError = 'Target OS (Windows 11) not explicitly listed in MSRC SUG advisories for CVE-2026-85880'
                    ProductsError            = $null
                    AuditDate                = '2026-12-06'
                }
            )
        }

        $md = New-AuditReport -OutputPath (Join-Path $TestDrive 'rep11.md')
        $md | Should -Match '\| KEV Vulnerabilities \(Unknown\) \| 1 \|'
        $md | Should -Match '1 UNKNOWN KEV entry\(ies\) require manual verification'
        $md | Should -Match 'Unknown KEV reasons'
        $md | Should -Match 'CVE-2026-85880.*Target OS \(Windows 11\) not explicitly listed'
    }

    It 'REP-12 (R8-02/R8-03/R8-05): Incomplete coverage suppresses numeric F score, drivers are informational, and PSWindowsUpdate is never recommended' {
        Mock Test-SecurityFeature {
            return @(
                [PSCustomObject]@{ CheckId = 'SEC-ELEV-001'; Name = 'Administrator Privileges'; Status = 'REQUIRES ELEVATION'; Severity = 'Informational'; Summary = 'Non-admin'; Reason = 'Non-admin'; Evidence = @(); Source = 'Test'; Timestamp = (Get-Date).ToString('o'); Confidence = 'High'; Items = @(); Error = $null },
                [PSCustomObject]@{ CheckId = 'SEC-BL-001'; Name = 'BitLocker System Volume'; Status = 'REQUIRES ELEVATION'; Severity = 'Informational'; Summary = 'Elev'; Reason = 'Elev'; Evidence = @(); Source = 'Test'; Timestamp = (Get-Date).ToString('o'); Confidence = 'High'; Items = @(); Error = $null },
                [PSCustomObject]@{ CheckId = 'SEC-WD-001'; Name = 'Windows Defender'; Status = 'PASS'; Severity = 'Informational'; Summary = 'OK'; Reason = 'OK'; Evidence = @(); Source = 'Test'; Timestamp = (Get-Date).ToString('o'); Confidence = 'High'; Items = @(); Error = $null }
            )
        }
        Mock Get-PendingWindowsUpdate {
            return [PSCustomObject]@{
                CheckId          = 'SEC-WU-001'
                Name             = 'Pending Windows Updates'
                Status           = 'AFFECTED'
                Severity         = 'Low'
                Summary          = '1 driver update'
                Reason           = '1 driver update'
                Evidence         = @('1 driver update')
                Source           = 'WUA'
                Timestamp        = (Get-Date).ToString('o')
                Confidence       = 'High'
                Items            = @([PSCustomObject]@{ Title = 'Lenovo Driver'; KB = 'N/A'; Category = 'Drivers'; Severity = 'Unknown'; SizeMB = 1.0 })
                Error            = $null
                PendingReboot    = $false
                SearchCriteria   = 'IsInstalled=0 AND IsHidden=0'
                SearchResultCode = 2
            }
        }

        $md = New-AuditReport -OutputPath (Join-Path $TestDrive 'rep12.md')
        # R8-02: 1/2 security controls (50% coverage, excluding SEC-ELEV-001) -> Incomplete score
        $md | Should -Match 'Incomplete \(not meaningful at 50% coverage\)'
        $md | Should -Match '50% \(1/2 security controls completed\)'
        # R10-01: Standard-user elevation gaps must mark audit incomplete, never "No critical findings"
        $md | Should -Match 'Overall: Audit incomplete'
        $md | Should -Not -Match 'Overall: No critical findings'
        $md | Should -Match '1 security check\(s\) require Administrator privileges: BitLocker System Volume'
        $last = Get-LastAuditResult
        $last.AuditComplete | Should -Be $false
        $last.CriticalIssues | Should -Be 0
        $last.HasCriticalFindings | Should -Be $true
        # R8-03: Pure driver update is informational, not counted in critical PendingWindowsUpdates
        $md | Should -Match '\| Pending Windows Updates \(Security/Quality\) \| 0 \|'
        $md | Should -Match '\| Pending Driver Updates \(Informational\) \| 1 \|'
        # R8-05: Never recommend third-party PSWindowsUpdate or -AutoReboot
        $md | Should -Not -Match 'PSWindowsUpdate'
        $md | Should -Not -Match 'AutoReboot'
    }

    It 'REP-13 (R10-01): Standard-user REQUIRES ELEVATION produces AUDIT_INCOMPLETE in JSON and AuditComplete=false' {
        Mock Test-SecurityFeature {
            return @(
                [PSCustomObject]@{ CheckId = 'SEC-ELEV-001'; Name = 'Administrator Privileges'; Status = 'REQUIRES ELEVATION'; Severity = 'Informational'; Summary = 'Non-admin'; Reason = 'Non-admin'; Evidence = @(); Source = 'Test'; Timestamp = (Get-Date).ToString('o'); Confidence = 'High'; Items = @(); Error = $null },
                [PSCustomObject]@{ CheckId = 'SEC-SB-001'; Name = 'Secure Boot'; Status = 'REQUIRES ELEVATION'; Severity = 'Informational'; Summary = 'Elev'; Reason = 'Elev'; Evidence = @(); Source = 'Test'; Timestamp = (Get-Date).ToString('o'); Confidence = 'High'; Items = @(); Error = $null },
                [PSCustomObject]@{ CheckId = 'SEC-TPM-001'; Name = 'TPM 2.0'; Status = 'REQUIRES ELEVATION'; Severity = 'Informational'; Summary = 'Elev'; Reason = 'Elev'; Evidence = @(); Source = 'Test'; Timestamp = (Get-Date).ToString('o'); Confidence = 'High'; Items = @(); Error = $null },
                [PSCustomObject]@{ CheckId = 'SEC-WD-001'; Name = 'Windows Defender'; Status = 'PASS'; Severity = 'Informational'; Summary = 'OK'; Reason = 'OK'; Evidence = @(); Source = 'Test'; Timestamp = (Get-Date).ToString('o'); Confidence = 'High'; Items = @(); Error = $null }
            )
        }

        $jsonText = New-AuditReport -OutputPath (Join-Path $TestDrive 'rep13.json') -Format JSON
        $parsed = $jsonText | ConvertFrom-Json
        $parsed.auditMetadata.auditComplete | Should -Be $false
        $parsed.executiveSummary.auditComplete | Should -Be $false
        $parsed.executiveSummary.overallStatus | Should -Be 'AUDIT_INCOMPLETE'
        ($parsed.auditMetadata.auditErrors -join '; ') | Should -Match '2 security check\(s\) require Administrator privileges: Secure Boot, TPM 2\.0'

        $last = Get-LastAuditResult
        $last.AuditComplete | Should -Be $false
        $last.CriticalIssues | Should -Be 0
        $last.HasCriticalFindings | Should -Be $true
    }

    It 'REP-14 (R10-05): Mixed driver and security/quality Windows Updates are counted separately' {
        Mock Get-PendingWindowsUpdate {
            return [PSCustomObject]@{
                CheckId          = 'SEC-WU-001'
                Name             = 'Pending Windows Updates'
                Status           = 'AFFECTED'
                Severity         = 'High'
                Summary          = '2 updates pending'
                Reason           = '2 updates pending'
                Evidence         = @('2 updates pending')
                Source           = 'WUA'
                Timestamp        = (Get-Date).ToString('o')
                Confidence       = 'High'
                Items            = @(
                    [PSCustomObject]@{ Title = 'Lenovo System Firmware Driver'; KB = 'N/A'; Category = 'Drivers'; Severity = 'Unknown'; SizeMB = 2.5 },
                    [PSCustomObject]@{ Title = '2026-12 Cumulative Security Update for Windows 11'; KB = 'KB5050009'; Category = 'Security Updates'; Severity = 'Important'; SizeMB = 450.0 }
                )
                Error            = $null
                PendingReboot    = $false
                SearchCriteria   = 'IsInstalled=0 AND IsHidden=0'
                SearchResultCode = 2
            }
        }

        $md = New-AuditReport -OutputPath (Join-Path $TestDrive 'rep14.md')
        $md | Should -Match '\| Pending Windows Updates \(Security/Quality\) \| 1 \|'
        $md | Should -Match '\| Pending Driver Updates \(Informational\) \| 1 \|'
        $last = Get-LastAuditResult
        $last.AuditComplete | Should -Be $true
        $last.CriticalIssues | Should -Be 1
    }

    It 'REP-15 (R10-04): Failed Device Encryption remediation mentions Windows hardware prerequisites' {
        Mock Test-SecurityFeature {
            return @(
                [PSCustomObject]@{ CheckId = 'SEC-DE-001'; Name = 'Device Encryption (Home)'; Status = 'FAIL'; Severity = 'High'; Summary = 'Off'; Reason = 'Device Encryption is not enabled on C:'; Evidence = @('ProtectionStatus: 0'); Source = 'Test'; Timestamp = (Get-Date).ToString('o'); Confidence = 'High'; Items = @(); Error = $null }
            )
        }

        $md = New-AuditReport -OutputPath (Join-Path $TestDrive 'rep15.md')
        $md | Should -Match 'hardware prerequisites for Device Encryption'
    }

    It 'REP-16 (R12-01/R12-02): New-AuditReport passes NVD options to KEV collector and never writes NvdApiKey to Markdown or JSON output' {
        $sentinel = 'NEVER-LEAK-NVD-KEY-987654'
        $secKey = ConvertTo-SecureString $sentinel -AsPlainText -Force
        $script:seenMaxNvd = $null
        $script:seenMinAge = $null
        Mock Get-KevVulnerabilityStatus {
            param($BuildInfo, $LookbackMonths, $IsServer, $AuditDate, $MaxNvdLookups, $NotApplicableMinAgeDays, $NvdApiKey)
            $script:seenMaxNvd = $MaxNvdLookups
            $script:seenMinAge = $NotApplicableMinAgeDays
            return @()
        }

        $md = New-AuditReport -OutputPath (Join-Path $TestDrive 'rep16.md') -NvdApiKey $secKey -MaxNvdLookups 3 -NotApplicableMinAgeDays 60
        $json = New-AuditReport -OutputPath (Join-Path $TestDrive 'rep16.json') -Format JSON -NvdApiKey $secKey -MaxNvdLookups 3 -NotApplicableMinAgeDays 60

        $script:seenMaxNvd | Should -Be 3
        $script:seenMinAge | Should -Be 60
        $md | Should -Not -Match $sentinel
        $json | Should -Not -Match $sentinel
    }
}